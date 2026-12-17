//! Opening hosts in other programs: browser, SSH client, file shares, remote desktop.

use std::net::IpAddr;

fn host_part(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

pub fn web(ip: IpAddr, port: u16) -> std::io::Result<()> {
    let scheme = if matches!(port, 443 | 8443 | 8006) {
        "https"
    } else {
        "http"
    };
    let default = (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
    let url = if default {
        format!("{scheme}://{}/", host_part(ip))
    } else {
        format!("{scheme}://{}:{port}/", host_part(ip))
    };
    open::that_detached(url)
}

pub fn ssh(ip: IpAddr) -> std::io::Result<()> {
    open::that_detached(format!("ssh://{}", host_part(ip)))
}

pub fn shares(ip: IpAddr) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        std::process::Command::new("explorer")
            .arg(format!("\\\\{ip}"))
            .spawn()
            .map(|_| ())
    }
    #[cfg(not(windows))]
    {
        open::that_detached(format!("smb://{}/", host_part(ip)))
    }
}

/// Open one shared folder: `\\ip\name` on Windows, `smb://ip/name` elsewhere.
pub fn share(ip: IpAddr, name: &str) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        std::process::Command::new("explorer")
            .arg(format!("\\\\{ip}\\{name}"))
            .spawn()
            .map(|_| ())
    }
    #[cfg(not(windows))]
    {
        let encoded: String = name
            .bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect();
        open::that_detached(format!("smb://{}/{encoded}", host_part(ip)))
    }
}

pub fn remote_desktop(ip: IpAddr) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        std::process::Command::new("mstsc")
            .arg(format!("/v:{ip}"))
            .spawn()
            .map(|_| ())
    }
    #[cfg(not(windows))]
    {
        open::that_detached(format!("rdp://full%20address=s:{}", host_part(ip)))
    }
}

pub fn vnc(ip: IpAddr) -> std::io::Result<()> {
    open::that_detached(format!("vnc://{}", host_part(ip)))
}

/// Remote actions on Windows computers, using the built-in `shutdown.exe` and `msg.exe`
/// with the current user's credentials (the same mechanism SoftPerfect uses).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Remote {
    Shutdown,
    Restart,
    Abort,
    Message,
}

impl Remote {
    pub fn label(self) -> &'static str {
        match self {
            Remote::Shutdown => "Shut down",
            Remote::Restart => "Restart",
            Remote::Abort => "Cancel a pending shutdown",
            Remote::Message => "Send a message",
        }
    }

    /// The program and arguments that would run.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn command(self, ip: IpAddr, text: &str) -> (String, Vec<String>) {
        let target = format!("\\\\{ip}");
        let text: String = text.chars().filter(|c| !c.is_control()).take(250).collect();
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        match self {
            Remote::Shutdown => (
                "shutdown".into(),
                s(&["/s", "/m", &target, "/t", "60", "/c", &text]),
            ),
            Remote::Restart => (
                "shutdown".into(),
                s(&["/r", "/m", &target, "/t", "60", "/c", &text]),
            ),
            Remote::Abort => ("shutdown".into(), s(&["/a", "/m", &target])),
            Remote::Message => ("msg".into(), s(&["*", &format!("/server:{ip}"), &text])),
        }
    }
}

/// Blocking: run it and return the tool's error text on failure.
pub fn remote(ip: IpAddr, what: Remote, text: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let (prog, args) = what.command(ip, text);
        let out = std::process::Command::new(prog)
            .args(args)
            .creation_flags(0x0800_0000)
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let msg = if err.is_empty() {
                String::from_utf8_lossy(&out.stdout).trim().to_string()
            } else {
                err
            };
            Err(if msg.is_empty() {
                format!("exit code {:?}", out.status.code())
            } else {
                msg
            })
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (ip, what, text);
        Err("remote shutdown and messages are only available on Windows".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_commands() {
        let ip: IpAddr = "192.168.1.20".parse().unwrap();
        let (p, a) = Remote::Shutdown.command(ip, "Updates\ttonight");
        assert_eq!(p, "shutdown");
        assert_eq!(
            a,
            vec![
                "/s",
                "/m",
                r"\\192.168.1.20",
                "/t",
                "60",
                "/c",
                "Updatestonight"
            ]
        );
        let (p, a) = Remote::Message.command(ip, "Hello");
        assert_eq!((p.as_str(), a[1].as_str()), ("msg", "/server:192.168.1.20"));
    }
}
