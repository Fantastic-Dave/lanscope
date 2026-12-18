//! Scan result types.

use crate::classify::DeviceKind;
use crate::mac::Mac;
use crate::probe::CertInfo;
use crate::shares::Share;
use crate::snmp::SnmpInfo;
use crate::upnp::UpnpInfo;
use crate::wsd::WsdInfo;
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};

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
    /// Listed in a router's ARP table (read over SNMP).
    Router,
}

impl fmt::Display for FoundBy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            FoundBy::Local => "local",
            FoundBy::Icmp => "ping",
            FoundBy::Tcp => "tcp",
            FoundBy::Arp => "arp",
            FoundBy::Router => "router",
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
#[serde(default)]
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

    /// Multicast DNS (Bonjour/Avahi) name, e.g. `Daves-MacBook.local`.
    pub mdns_name: Option<String>,
    pub snmp: Option<SnmpInfo>,
    pub upnp: Option<UpnpInfo>,
    /// WS-Discovery answer (ONVIF cameras, Windows PCs, WSD printers).
    pub wsd: Option<WsdInfo>,
    /// What kind of device this looks like.
    pub kind: Option<DeviceKind>,
    /// IPv6 addresses seen for the same MAC address.
    pub ipv6: Vec<Ipv6Addr>,
    /// Other MAC addresses that also claimed this IP address — a likely address conflict.
    pub mac_conflict: Vec<Mac>,
    /// Visible SMB shared folders and printers.
    pub shares: Vec<Share>,
    /// Certificate presented on the first HTTPS port.
    pub tls: Option<CertInfo>,

    /// Name the user gave this device (from the device inventory).
    pub alias: Option<String>,
    pub comment: Option<String>,
    /// Not seen in any earlier scan.
    pub is_new: bool,
    pub first_seen: Option<DateTime<Local>>,
}

impl Default for Host {
    fn default() -> Self {
        Host::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
    }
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
            mdns_name: None,
            snmp: None,
            upnp: None,
            wsd: None,
            kind: None,
            ipv6: Vec::new(),
            mac_conflict: Vec::new(),
            shares: Vec::new(),
            tls: None,
            alias: None,
            comment: None,
            is_new: false,
            first_seen: None,
        }
    }

    pub fn set_mac(&mut self, mac: Mac) {
        if mac.is_valid_unicast() {
            self.mac = Some(mac);
            self.vendor = mac.vendor();
        }
    }

    /// Best available name: the user's own label, then names found by the scan.
    pub fn display_name(&self) -> Option<&str> {
        self.alias.as_deref().or_else(|| self.found_name())
    }

    /// Record that `other` also answered for this address (an IP conflict) unless it is
    /// the known MAC.
    pub fn note_mac_claim(&mut self, other: Mac) {
        if other.is_valid_unicast()
            && self.mac != Some(other)
            && !self.mac_conflict.contains(&other)
        {
            if self.mac.is_none() {
                self.set_mac(other);
            } else {
                self.mac_conflict.push(other);
            }
        }
    }

    /// "Also claimed by AA:BB:… (Vendor)" for display.
    pub fn conflict_text(&self) -> Option<String> {
        if self.mac_conflict.is_empty() {
            return None;
        }
        let list: Vec<String> = self
            .mac_conflict
            .iter()
            .map(|m| match m.vendor() {
                Some(v) => format!("{m} ({v})"),
                None => m.to_string(),
            })
            .collect();
        Some(format!("also claimed by {}", list.join(", ")))
    }

    /// Best name discovered on the network: DNS, NetBIOS, mDNS, SNMP, UPnP.
    pub fn found_name(&self) -> Option<&str> {
        self.hostname
            .as_deref()
            .or(self.netbios_name.as_deref())
            .or(self.mdns_name.as_deref())
            .or(self.snmp.as_ref().and_then(|s| s.name.as_deref()))
            .or(self.upnp.as_ref().and_then(|u| u.friendly_name.as_deref()))
            .or(self.wsd.as_ref().and_then(|w| w.name.as_deref()))
    }

    /// What the device is, from UPnP or SNMP: "Living Room TV (Samsung QE55Q60T)".
    pub fn device(&self) -> Option<String> {
        self.upnp
            .as_ref()
            .and_then(|u| u.summary())
            .or_else(|| self.wsd.as_ref().and_then(|w| w.summary()))
            .or_else(|| {
                self.snmp
                    .as_ref()
                    .and_then(|s| s.description.as_ref())
                    .map(|d| d.chars().take(80).collect())
            })
    }

    pub fn shares_string(&self) -> String {
        self.shares
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_claims_and_conflicts() {
        let mut h = Host::new("192.168.1.50".parse().unwrap());
        let a: Mac = "00:11:32:aa:bb:cc".parse().unwrap();
        let b: Mac = "3c:22:fb:01:02:03".parse().unwrap();
        h.note_mac_claim(a); // first claim just fills the MAC
        assert_eq!(h.mac, Some(a));
        assert!(h.mac_conflict.is_empty());
        h.note_mac_claim(a); // same MAC again: no conflict
        h.note_mac_claim(Mac::ZERO); // junk ignored
        assert!(h.conflict_text().is_none());
        h.note_mac_claim(b);
        h.note_mac_claim(b);
        assert_eq!(h.mac_conflict, vec![b]);
        assert!(h.conflict_text().unwrap().contains("3C:22:FB:01:02:03"));
    }
}
