//! Finding DHCP servers — including rogue ones — by broadcasting a DHCPDISCOVER and
//! collecting every DHCPOFFER. Nothing is accepted: no DHCPREQUEST is ever sent, so no
//! address is leased.
//!
//! DHCP replies go to UDP port 68, which needs administrator/root rights and may be
//! held by the system's own DHCP client.

use crate::mac::Mac;
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DhcpOffer {
    /// Server identifier (option 54), or the packet's source address.
    pub server: Ipv4Addr,
    /// Where the reply came from (differs from `server` behind a relay).
    pub from: IpAddr,
    pub offered: Ipv4Addr,
    pub subnet_mask: Option<Ipv4Addr>,
    pub routers: Vec<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    pub domain: Option<String>,
    pub lease_secs: Option<u32>,
}

const MAGIC: [u8; 4] = [99, 130, 83, 99];

/// A random, locally administered MAC so we never disturb this machine's own lease.
pub fn probe_mac(seed: u64) -> Mac {
    let b = seed.to_le_bytes();
    Mac([(b[0] & 0xFC) | 0x02, b[1], b[2], b[3], b[4], b[5]])
}

pub fn build_discover(xid: u32, mac: Mac) -> Vec<u8> {
    let mut p = vec![0u8; 236];
    p[0] = 1; // BOOTREQUEST
    p[1] = 1; // Ethernet
    p[2] = 6; // hardware address length
    p[4..8].copy_from_slice(&xid.to_be_bytes());
    p[10] = 0x80; // broadcast flag: servers must broadcast the reply
    p[28..34].copy_from_slice(&mac.0);
    p.extend_from_slice(&MAGIC);
    p.extend_from_slice(&[53, 1, 1]); // DHCPDISCOVER
    p.extend_from_slice(&[55, 6, 1, 3, 6, 15, 51, 54]); // parameter request list
    p.extend_from_slice(&[12, 8]); // host name
    p.extend_from_slice(b"lanscope");
    p.push(255);
    p.resize(300, 0);
    p
}

fn ipv4s(b: &[u8]) -> Vec<Ipv4Addr> {
    let (chunks, _) = b.as_chunks::<4>();
    chunks.iter().map(|c| Ipv4Addr::from(*c)).collect()
}

/// Parse a DHCPOFFER answering `xid`.
pub fn parse_offer(buf: &[u8], xid: u32, from: IpAddr) -> Option<DhcpOffer> {
    if buf.len() < 240 || buf[0] != 2 || buf[4..8] != xid.to_be_bytes() || buf[236..240] != MAGIC {
        return None;
    }
    let offered = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
    let (mut msg_type, mut server, mut mask, mut lease, mut domain) =
        (None, None, None, None, None);
    let (mut routers, mut dns) = (Vec::new(), Vec::new());
    let mut i = 240;
    while i < buf.len() {
        let code = buf[i];
        if code == 255 {
            break;
        }
        if code == 0 {
            i += 1;
            continue;
        }
        let len = *buf.get(i + 1)? as usize;
        let v = buf.get(i + 2..i + 2 + len)?;
        match code {
            53 => msg_type = v.first().copied(),
            54 => server = ipv4s(v).first().copied(),
            1 => mask = ipv4s(v).first().copied(),
            3 => routers = ipv4s(v),
            6 => dns = ipv4s(v),
            15 => {
                domain = Some(
                    String::from_utf8_lossy(v)
                        .trim_end_matches('\0')
                        .to_string(),
                )
            }
            51 if len == 4 => lease = Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]])),
            _ => {}
        }
        i += 2 + len;
    }
    if msg_type != Some(2) {
        return None; // not an OFFER
    }
    let server = server.or(match from {
        IpAddr::V4(v4) => Some(v4),
        _ => None,
    })?;
    Some(DhcpOffer {
        server,
        from,
        offered,
        subnet_mask: mask,
        routers,
        dns,
        domain: domain.filter(|d| !d.is_empty()),
        lease_secs: lease,
    })
}

fn bind_68() -> Result<tokio::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    s.set_broadcast(true)?;
    let addr: SocketAddr = "0.0.0.0:68".parse().expect("valid");
    if let Err(e) = s.bind(&addr.into()) {
        return Err(match e.kind() {
            std::io::ErrorKind::PermissionDenied => anyhow!(
                "finding DHCP servers needs administrator (Windows) or root (Linux/macOS) rights \
                 to use UDP port 68"
            ),
            std::io::ErrorKind::AddrInUse => anyhow!(
                "UDP port 68 is held by another program (the system DHCP client); \
                 run as administrator/root or stop that client briefly"
            ),
            _ => anyhow!("could not open UDP port 68: {e}"),
        });
    }
    s.set_nonblocking(true)?;
    Ok(tokio::net::UdpSocket::from_std(s.into())?)
}

/// Broadcast a DISCOVER on every local network and collect offers for `wait`.
pub async fn discover(wait: Duration) -> Result<Vec<DhcpOffer>> {
    let mut dests = vec![Ipv4Addr::BROADCAST];
    dests.extend(
        crate::iface::local_networks()
            .iter()
            .map(|n| n.network.broadcast()),
    );
    dests.sort();
    dests.dedup();
    let targets: Vec<SocketAddr> = dests
        .into_iter()
        .map(|d| SocketAddr::from((d, 67)))
        .collect();
    discover_via(&targets, wait).await
}

/// Send DISCOVERs to `targets` (normally broadcast addresses) and collect offers.
pub async fn discover_via(targets: &[SocketAddr], wait: Duration) -> Result<Vec<DhcpOffer>> {
    let sock = bind_68()?;
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let xid = (seed as u32) ^ std::process::id();
    let packet = build_discover(xid, probe_mac(seed.rotate_left(17)));
    for t in targets {
        let _ = sock.send_to(&packet, t).await;
    }
    let mut offers: Vec<DhcpOffer> = Vec::new();
    let mut buf = vec![0u8; 1500];
    let deadline = tokio::time::Instant::now() + wait;
    while let Ok(Ok((n, from))) = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await
    {
        if let Some(o) = parse_offer(&buf[..n], xid, from.ip()) {
            if !offers.iter().any(|x| x.server == o.server) {
                offers.push(o);
            }
        }
    }
    offers.sort_by_key(|o| o.server);
    Ok(offers)
}

/// True when more than one DHCP server answers — usually a rogue or misconfigured one.
pub fn rogue_suspected(offers: &[DhcpOffer]) -> bool {
    offers.len() > 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_layout() {
        let mac = probe_mac(0x1234_5678_9abc);
        assert!(mac.is_locally_administered() && !mac.is_multicast());
        let p = build_discover(0xdeadbeef, mac);
        assert_eq!(p.len(), 300);
        assert_eq!(&p[4..8], &[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(&p[236..240], &MAGIC);
        assert_eq!(&p[240..243], &[53, 1, 1]);
    }

    fn offer(xid: u32) -> Vec<u8> {
        let mut p = vec![0u8; 236];
        p[0] = 2;
        p[4..8].copy_from_slice(&xid.to_be_bytes());
        p[16..20].copy_from_slice(&[192, 168, 1, 57]);
        p.extend_from_slice(&MAGIC);
        p.extend_from_slice(&[53, 1, 2, 54, 4, 192, 168, 1, 1, 1, 4, 255, 255, 255, 0]);
        p.extend_from_slice(&[3, 4, 192, 168, 1, 1, 6, 8, 1, 1, 1, 1, 8, 8, 8, 8]);
        p.extend_from_slice(&[51, 4, 0, 0, 0x0e, 0x10, 15, 4, b'h', b'o', b'm', b'e', 255]);
        p
    }

    #[test]
    fn parses_offer() {
        let from: IpAddr = "192.168.1.1".parse().unwrap();
        let o = parse_offer(&offer(7), 7, from).unwrap();
        assert_eq!(o.offered, Ipv4Addr::new(192, 168, 1, 57));
        assert_eq!(o.server, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(o.subnet_mask, Some(Ipv4Addr::new(255, 255, 255, 0)));
        assert_eq!(o.dns.len(), 2);
        assert_eq!(o.lease_secs, Some(3600));
        assert_eq!(o.domain.as_deref(), Some("home"));
        assert!(parse_offer(&offer(7), 8, from).is_none());
        let mut ack = offer(7);
        ack[242] = 5; // DHCPACK, not an offer
        assert!(parse_offer(&ack, 7, from).is_none());
        assert!(!rogue_suspected(std::slice::from_ref(&o)));
        let mut other = o.clone();
        other.server = Ipv4Addr::new(192, 168, 1, 66);
        assert!(rogue_suspected(&[o, other]));
    }
}
