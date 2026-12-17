//! Local network interfaces and automatic detection of the range to scan.

use crate::mac::Mac;
use ipnet::Ipv4Net;
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Serialize)]
pub struct LocalNetwork {
    pub interface: String,
    pub index: u32,
    pub description: Option<String>,
    pub address: Ipv4Addr,
    pub network: Ipv4Net,
    pub mac: Option<Mac>,
    pub gateway: Option<Ipv4Addr>,
    pub is_default: bool,
    /// This interface's own IPv6 addresses.
    pub ipv6: Vec<Ipv6Addr>,
}

impl LocalNetwork {
    /// Range suggested for scanning. Very large subnets are narrowed to the /24 around
    /// our own address so a corporate /16 doesn't turn into a 65k-host sweep by accident.
    pub fn suggested_range(&self) -> Ipv4Net {
        if self.network.prefix_len() < 22 {
            Ipv4Net::new(self.address, 24).unwrap().trunc()
        } else {
            self.network.trunc()
        }
    }

    pub fn label(&self) -> String {
        let name = self
            .description
            .as_deref()
            .filter(|d| !d.is_empty())
            .unwrap_or(&self.interface);
        format!("{name} — {}/{}", self.address, self.network.prefix_len())
    }
}

/// All up, non-loopback interfaces with an IPv4 address. Default-route interface first.
pub fn local_networks() -> Vec<LocalNetwork> {
    let default_index = netdev::get_default_interface().ok().map(|i| i.index);
    let mut nets = Vec::new();
    for itf in netdev::get_interfaces() {
        if itf.is_loopback() || !itf.is_up() {
            continue;
        }
        let gateway = itf.gateway.as_ref().and_then(|g| g.ipv4.first().copied());
        let mac = itf
            .mac_addr
            .map(|m| Mac(m.octets()))
            .filter(|m| m.is_valid_unicast());
        for net in &itf.ipv4 {
            if net.addr().is_link_local() {
                continue;
            }
            nets.push(LocalNetwork {
                interface: itf.name.clone(),
                index: itf.index,
                ipv6: itf.ipv6.iter().map(|n| n.addr()).collect(),
                description: itf.friendly_name.clone().or(itf.description.clone()),
                address: net.addr(),
                network: Ipv4Net::new(net.addr(), net.prefix_len())
                    .unwrap_or(Ipv4Net::from(net.addr())),
                mac,
                gateway,
                is_default: Some(itf.index) == default_index,
            });
        }
    }
    nets.sort_by_key(|n| (!n.is_default, n.interface.clone()));
    nets
}

/// The range to scan when the user doesn't give one, as a CIDR string.
pub fn default_range() -> Option<String> {
    local_networks()
        .first()
        .map(|n| n.suggested_range().to_string())
}

/// Our own addresses and their MACs, so the local machine shows up with full details.
pub fn own_addresses() -> Vec<(IpAddr, Option<Mac>)> {
    local_networks()
        .into_iter()
        .map(|n| (IpAddr::V4(n.address), n.mac))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn narrows_big_networks() {
        let n = LocalNetwork {
            interface: "eth0".into(),
            index: 2,
            ipv6: vec![],
            description: None,
            address: "10.20.30.40".parse().unwrap(),
            network: "10.20.0.0/16".parse().unwrap(),
            mac: None,
            gateway: None,
            is_default: true,
        };
        assert_eq!(n.suggested_range().to_string(), "10.20.30.0/24");
    }

    #[test]
    fn enumerates_without_panicking() {
        let _ = local_networks();
        let _ = default_range();
    }
}
