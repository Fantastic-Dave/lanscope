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
