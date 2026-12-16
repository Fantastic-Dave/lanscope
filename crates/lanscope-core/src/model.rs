//! Scan result types.

use crate::mac::Mac;
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;

/// How a host was found to be alive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FoundBy {
    /// This machine.
    Local,
    /// ICMP echo reply.
    Icmp,
    /// A TCP port answered (open or reset).
    Tcp,
    /// Present in the ARP/neighbour cache — the host ignores ping and TCP but answers ARP.
    Arp,
}

impl fmt::Display for FoundBy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            FoundBy::Local => "local",
            FoundBy::Icmp => "ping",
            FoundBy::Tcp => "tcp",
            FoundBy::Arp => "arp",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpenPort {
    pub port: u16,
    pub service: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
}

impl fmt::Display for OpenPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.service.is_empty() {
            write!(f, "{}", self.port)
        } else {
            write!(f, "{}/{}", self.port, self.service)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Host {
    pub ip: IpAddr,
    pub alive: bool,
    pub found_by: Option<FoundBy>,
    /// Round-trip time in milliseconds.
    pub rtt_ms: Option<f64>,
    pub ttl: Option<u8>,
    pub os_hint: Option<String>,
    pub hostname: Option<String>,
    pub mac: Option<Mac>,
    pub vendor: Option<String>,
    pub netbios_name: Option<String>,
    pub workgroup: Option<String>,
    pub netbios_user: Option<String>,
    pub shares_files: bool,
    pub open_ports: Vec<OpenPort>,
    pub http_title: Option<String>,
    pub http_server: Option<String>,
    pub is_self: bool,
    pub is_gateway: bool,
    pub last_seen: Option<DateTime<Local>>,
}

impl Host {
    pub fn new(ip: IpAddr) -> Self {
        Host {
            ip,
            alive: false,
            found_by: None,
            rtt_ms: None,
            ttl: None,
            os_hint: None,
            hostname: None,
            mac: None,
            vendor: None,
            netbios_name: None,
            workgroup: None,
            netbios_user: None,
            shares_files: false,
            open_ports: Vec::new(),
            http_title: None,
            http_server: None,
            is_self: false,
            is_gateway: false,
            last_seen: None,
        }
    }

    pub fn set_mac(&mut self, mac: Mac) {
        if mac.is_valid_unicast() {
            self.mac = Some(mac);
            self.vendor = mac.vendor();
        }
    }

    /// Best available name: DNS, then NetBIOS.
    pub fn display_name(&self) -> Option<&str> {
        self.hostname.as_deref().or(self.netbios_name.as_deref())
    }

    pub fn ports_string(&self) -> String {
        self.open_ports
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub fn has_port(&self, port: u16) -> bool {
        self.open_ports.iter().any(|p| p.port == port)
    }
}

/// Rough OS family from the initial TTL of an ICMP reply.
pub fn os_from_ttl(ttl: u8) -> &'static str {
    match ttl {
        0..=64 => "Linux/Unix/macOS",
        65..=128 => "Windows",
        _ => "Network device",
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Summary {
    pub scanned: usize,
    pub alive: usize,
    pub open_ports: usize,
    pub elapsed_ms: u128,
    pub cancelled: bool,
}
