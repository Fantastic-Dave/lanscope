//! TCP port specifications, service names and connect scanning.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Ports checked by default — the services people usually want to see on a LAN.
pub const DEFAULT_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 548, 554, 631, 993, 995, 1433, 1883,
    3306, 3389, 5000, 5432, 5900, 8006, 8080, 8443, 9100,
];

/// Ports used for TCP-based host discovery when ICMP is blocked or unavailable.
/// A refused connection (RST) proves the host is up just as well as an open port.
pub const DISCOVERY_PORTS: &[u16] = &[80, 443, 22, 445, 139, 3389, 135, 8080, 5000, 62078];

/// Well-known service names.
pub fn service_name(port: u16) -> &'static str {
    match port {
        20 | 21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 | 587 => "smtp",
        53 => "dns",
        67 | 68 => "dhcp",
        80 | 8000 | 8008 | 8080 | 8081 | 8888 => "http",
        88 => "kerberos",
        110 => "pop3",
        111 => "rpcbind",
        123 => "ntp",
        135 => "msrpc",
        137..=139 => "netbios",
        143 => "imap",
        161 => "snmp",
        389 => "ldap",
        443 | 8443 => "https",
        445 => "smb",
        465 => "smtps",
        515 => "lpd",
        548 => "afp",
        554 => "rtsp",
        631 => "ipp",
        636 => "ldaps",
        873 => "rsync",
        993 => "imaps",
        995 => "pop3s",
        1080 => "socks",
        1433 => "mssql",
        1521 => "oracle",
        1883 => "mqtt",
        2049 => "nfs",
        3000 => "http-dev",
        3306 => "mysql",
        3389 => "rdp",
        5000 => "upnp/http",
        5353 => "mdns",
        5432 => "postgres",
        5900..=5909 => "vnc",
        6379 => "redis",
        8006 => "proxmox",
        8123 => "home-assistant",
        9000 => "http-alt",
        9090 => "prometheus",
        9100 => "printer",
        9200 => "elasticsearch",
        27017 => "mongodb",
        32400 => "plex",
        62078 => "iphone-sync",
        _ => "",
    }
}

#[derive(Debug, thiserror::Error, PartialEq)]
#[error("invalid port specification '{0}'")]
pub struct PortSpecError(pub String);

/// Parse `22,80,443,8000-8100`. The keywords `default` and `all` are also accepted.
pub fn parse_ports(spec: &str) -> Result<Vec<u16>, PortSpecError> {
    let mut out = Vec::new();
    for tok in spec
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        let err = || PortSpecError(tok.to_string());
        match tok.to_ascii_lowercase().as_str() {
            "default" | "common" => out.extend_from_slice(DEFAULT_PORTS),
            "all" => out.extend(1..=u16::MAX),
            _ => {
                if let Some((a, b)) = tok.split_once('-') {
                    let a: u16 = a.trim().parse().map_err(|_| err())?;
                    let b: u16 = b.trim().parse().map_err(|_| err())?;
                    if a == 0 || b < a {
                        return Err(err());
                    }
                    out.extend(a..=b);
                } else {
                    let p: u16 = tok.parse().map_err(|_| err())?;
                    if p == 0 {
                        return Err(err());
                    }
                    out.push(p);
                }
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// Outcome of a single TCP connect attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Open,
    /// Host answered with RST: the port is closed but the host is alive.
    Closed,
    /// No answer before the timeout (filtered or host down).
    Silent,
}

pub async fn tcp_connect(ip: IpAddr, port: u16, wait: Duration) -> TcpState {
    match timeout(wait, TcpStream::connect(SocketAddr::new(ip, port))).await {
        Ok(Ok(_stream)) => TcpState::Open,
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => TcpState::Closed,
        _ => TcpState::Silent,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse() {
        assert_eq!(parse_ports("80, 22,80 1-3").unwrap(), vec![1, 2, 3, 22, 80]);
        assert_eq!(parse_ports("default").unwrap().len(), DEFAULT_PORTS.len());
        assert_eq!(parse_ports("all").unwrap().len(), 65535);
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("10-5").is_err());
        assert!(parse_ports("http").is_err());
    }

    #[tokio::test]
    async fn connect_states() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let wait = Duration::from_millis(500);
        assert_eq!(tcp_connect(lo, port, wait).await, TcpState::Open);
        drop(listener);
        // Windows takes ~1 s to report a refused connection (it retries the SYN).
        let refused_wait = Duration::from_secs(5);
        assert_eq!(tcp_connect(lo, port, refused_wait).await, TcpState::Closed);
    }
}
