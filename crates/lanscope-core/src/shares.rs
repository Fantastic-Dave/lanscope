//! Listing SMB shared folders and printers.
//!
//! Uses the operating system's own SMB client so authentication, signing and
//! SMB2/3 dialects are handled for us, as SoftPerfect does:
//! * Windows: `NetShareEnum` with the current user's credentials.
//! * macOS:   `smbutil view -N` (guest).
//! * Linux:   `smbclient -N -g -L` (guest), if Samba's client is installed.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ShareKind {
    Disk,
    Printer,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Share {
    pub name: String,
    pub kind: ShareKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

impl Share {
    /// Administrative shares (C$, ADMIN$, IPC$) are hidden by default.
    pub fn is_hidden(&self) -> bool {
        self.name.ends_with('$')
    }
}

/// Whether this platform can list shares at all (for a one-time warning).
pub fn available() -> bool {
    #[cfg(any(windows, target_os = "macos"))]
    {
        true
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        which("smbclient")
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn which(cmd: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(cmd).is_file()))
}

/// List the shares of `ip`; hidden (`$`) shares only if `include_hidden`.
pub async fn list(ip: IpAddr, wait: Duration, include_hidden: bool) -> Vec<Share> {
    let shares = tokio::time::timeout(wait, list_inner(ip, wait))
        .await
        .unwrap_or_default();
    shares
        .into_iter()
        .filter(|s| include_hidden || !s.is_hidden())
        .collect()
}

#[cfg(windows)]
async fn list_inner(ip: IpAddr, _wait: Duration) -> Vec<Share> {
    tokio::task::spawn_blocking(move || win::net_share_enum(&ip.to_string()))
        .await
        .unwrap_or_default()
}

#[cfg(not(windows))]
async fn list_inner(ip: IpAddr, wait: Duration) -> Vec<Share> {
    use tokio::process::Command;
    let host = match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => v6.to_string(),
    };
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = Command::new("smbutil");
        c.args(["view", "-N", &format!("//{host}")]);
        c
    };
    #[cfg(not(target_os = "macos"))]
    let mut cmd = {
        let mut c = Command::new("smbclient");
        let t = wait.as_secs().max(1).to_string();
        c.args(["-N", "-g", "-t", &t, "-L", &format!("//{host}")]);
        c
    };
    cmd.kill_on_drop(true)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let Ok(out) = cmd.output().await else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    #[cfg(target_os = "macos")]
    {
        let _ = wait;
        parse_smbutil(&text)
    }
    #[cfg(not(target_os = "macos"))]
    {
        parse_smbclient(&text)
    }
}

/// `smbclient -g -L` "grepable" output: `Disk|music|Music library`.
pub fn parse_smbclient(text: &str) -> Vec<Share> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.splitn(3, '|');
            let kind = match f.next()? {
                "Disk" => ShareKind::Disk,
                "Printer" => ShareKind::Printer,
                "IPC" => return None,
                _ => return None, // Server|..., Workgroup|... sections
            };
            let name = f.next()?.trim().to_string();
            let comment = f
                .next()
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .map(String::from);
            (!name.is_empty()).then_some(Share {
                name,
                kind,
                comment,
            })
        })
        .collect()
}

/// macOS `smbutil view` table:
/// ```text
/// Share                                           Type    Comments
/// -------------------------------
/// music                                           Disk    Music library
/// ```
pub fn parse_smbutil(text: &str) -> Vec<Share> {
    let mut out = Vec::new();
    let mut in_table = false;
    for line in text.lines() {
        if line.starts_with("---") {
            in_table = true;
            continue;
        }
        if !in_table || line.trim().is_empty() || line.contains("shares listed") {
            continue;
        }
        // The type column is the first of Disk/Printer/Pipe surrounded by spaces.
        let Some((pos, kind_str)) = ["  Disk", "  Printer", "  Pipe", "  Device"]
            .iter()
            .filter_map(|k| line.find(k).map(|p| (p, *k)))
            .min_by_key(|(p, _)| *p)
        else {
            continue;
        };
        let name = line[..pos].trim().to_string();
        let kind = match kind_str.trim() {
            "Disk" => ShareKind::Disk,
            "Printer" => ShareKind::Printer,
            _ => continue,
        };
        let comment = line[pos + kind_str.len()..].trim();
        out.push(Share {
            name,
            kind,
            comment: (!comment.is_empty()).then(|| comment.to_string()),
        });
    }
    out
}

#[cfg(windows)]
mod win {
    use super::{Share, ShareKind};
    use windows_sys::Win32::NetworkManagement::NetManagement::{
        NetApiBufferFree, MAX_PREFERRED_LENGTH,
    };
    use windows_sys::Win32::Storage::FileSystem::{NetShareEnum, SHARE_INFO_1};

    const STYPE_MASK: u32 = 0x0000_00FF;
    const STYPE_DISKTREE: u32 = 0;
    const STYPE_PRINTQ: u32 = 1;
    const NERR_SUCCESS: u32 = 0;
    const ERROR_MORE_DATA: u32 = 234;

    unsafe fn wide_to_string(p: *const u16) -> Option<String> {
        if p.is_null() {
            return None;
        }
        let mut len = 0;
        while *p.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
        (!s.trim().is_empty()).then(|| s.trim().to_string())
    }

    pub fn net_share_enum(server: &str) -> Vec<Share> {
        let wide: Vec<u16> = format!("\\\\{server}")
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut buf: *mut u8 = std::ptr::null_mut();
        let mut read = 0u32;
        let mut total = 0u32;
        let mut out = Vec::new();
        // SAFETY: documented NetShareEnum usage; the buffer it allocates is read only
        // for `read` entries and freed with NetApiBufferFree.
        unsafe {
            let rc = NetShareEnum(
                wide.as_ptr(),
                1,
                &mut buf,
                MAX_PREFERRED_LENGTH,
                &mut read,
                &mut total,
                std::ptr::null_mut(),
            );
            if (rc == NERR_SUCCESS || rc == ERROR_MORE_DATA) && !buf.is_null() {
                let entries = std::slice::from_raw_parts(buf as *const SHARE_INFO_1, read as usize);
                for e in entries {
                    let kind = match e.shi1_type & STYPE_MASK {
                        STYPE_DISKTREE => ShareKind::Disk,
                        STYPE_PRINTQ => ShareKind::Printer,
                        _ => continue,
                    };
                    if let Some(name) = wide_to_string(e.shi1_netname) {
                        out.push(Share {
                            name,
                            kind,
                            comment: wide_to_string(e.shi1_remark),
                        });
                    }
                }
            }
            if !buf.is_null() {
                NetApiBufferFree(buf as *const _);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smbclient_output() {
        let t = "Disk|music|Music library
Disk|public|
IPC|IPC$|IPC Service (Samba 4.19)
Printer|HP_LaserJet|HP LaserJet Pro
Disk|backup$|hidden

Server|NAS|Samba 4.19
Workgroup|WORKGROUP|NAS";
        let s = parse_smbclient(t);
        assert_eq!(s.len(), 4);
        assert_eq!(s[0].comment.as_deref(), Some("Music library"));
        assert_eq!(s[1].comment, None);
        assert_eq!(s[2].kind, ShareKind::Printer);
        assert!(s[3].is_hidden());
    }

    #[test]
    fn smbutil_output() {
        let t = "Share                                           Type    Comments
-------------------------------
music                                           Disk    Music library
IPC$                                            Pipe    IPC Service (Samba)
Family Photos                                   Disk
HP_LaserJet                                     Printer HP LaserJet Pro

3 shares listed";
        let s = parse_smbutil(t);
        assert_eq!(s.len(), 3);
        assert_eq!(s[1].name, "Family Photos");
        assert_eq!(s[2].kind, ShareKind::Printer);
    }
}
