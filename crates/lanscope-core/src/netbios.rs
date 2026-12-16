//! NetBIOS Node Status (NBSTAT) queries — UDP port 137.
//!
//! Windows machines, Samba servers and many NAS boxes answer with their computer
//! name, workgroup/domain, logged-in user and MAC address, even when they have no
//! DNS record.

use crate::mac::Mac;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;

#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct NetbiosInfo {
    pub name: Option<String>,
    pub workgroup: Option<String>,
    pub user: Option<String>,
    pub mac: Option<Mac>,
    /// True when the host registers the file-server service (`<20>`), i.e. it shares files.
    pub file_server: bool,
}

/// Build an NBSTAT request for the wildcard name `*`.
pub fn build_query(txid: u16) -> Vec<u8> {
    let mut p = Vec::with_capacity(50);
    p.extend_from_slice(&txid.to_be_bytes());
    p.extend_from_slice(&[0x00, 0x00]); // flags
    p.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
    p.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN, NS, AR
    p.push(0x20); // encoded name length
    let mut name = [0u8; 16];
    name[0] = b'*';
    for b in name {
        p.push(b'A' + (b >> 4));
        p.push(b'A' + (b & 0x0f));
    }
    p.push(0x00);
    p.extend_from_slice(&[0x00, 0x21]); // NBSTAT
    p.extend_from_slice(&[0x00, 0x01]); // IN
    p
}

/// Parse an NBSTAT response.
pub fn parse_response(buf: &[u8], txid: u16) -> Option<NetbiosInfo> {
    if buf.len() < 12 || u16::from_be_bytes([buf[0], buf[1]]) != txid {
        return None;
    }
    if u16::from_be_bytes([buf[6], buf[7]]) == 0 {
        return None; // no answers
    }
    // Skip the answer's NAME field (labels or a compression pointer).
    let mut i = 12;
    loop {
        let len = *buf.get(i)? as usize;
        if len == 0 {
            i += 1;
            break;
        }
        if len & 0xC0 == 0xC0 {
            i += 2;
            break;
        }
        i += 1 + len;
    }
    // TYPE(2) CLASS(2) TTL(4) RDLENGTH(2)
    i += 10;
    let count = *buf.get(i)? as usize;
    i += 1;

    let mut info = NetbiosInfo::default();
    for _ in 0..count {
        let entry = buf.get(i..i + 18)?;
        i += 18;
        let name = String::from_utf8_lossy(&entry[..15])
            .trim_end_matches(['\0', ' '])
            .to_string();
        let suffix = entry[15];
        let flags = u16::from_be_bytes([entry[16], entry[17]]);
        let group = flags & 0x8000 != 0;
        if name.is_empty() || name.starts_with('\u{1}') {
            continue;
        }
        match (suffix, group) {
            (0x00, false) if info.name.is_none() => info.name = Some(name),
            (0x00, true) if info.workgroup.is_none() => info.workgroup = Some(name),
            (0x1C | 0x1B, _) if info.workgroup.is_none() => info.workgroup = Some(name),
            (0x03, false) => {
                if info.name.as_deref() != Some(name.as_str()) && info.user.is_none() {
                    info.user = Some(name);
                }
            }
            (0x20, false) => {
                info.file_server = true;
                if info.name.is_none() {
                    info.name = Some(name);
                }
            }
            _ => {}
        }
    }
    if let Some(mac_bytes) = buf.get(i..i + 6) {
        let mac = Mac(mac_bytes.try_into().ok()?);
        if mac.is_valid_unicast() {
            info.mac = Some(mac);
        }
    }
    (info.name.is_some() || info.workgroup.is_some()).then_some(info)
}

/// Query a host. Returns `None` if it does not speak NetBIOS or doesn't answer in time.
pub async fn query(ip: IpAddr, wait: Duration) -> Option<NetbiosInfo> {
    let IpAddr::V4(_) = ip else { return None };
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let txid: u16 = (std::process::id() as u16) ^ (ip_low16(ip));
    let q = build_query(txid);
    let dst = SocketAddr::new(ip, 137);
    let mut buf = [0u8; 1024];
    // Two attempts: UDP may be dropped on busy Wi-Fi.
    for _ in 0..2 {
        sock.send_to(&q, dst).await.ok()?;
        if let Ok(Ok((n, from))) = timeout(wait / 2, sock.recv_from(&mut buf)).await {
            if from.ip() == ip {
                return parse_response(&buf[..n], txid);
            }
        }
    }
    None
}

fn ip_low16(ip: IpAddr) -> u16 {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            u16::from_be_bytes([o[2], o[3]])
        }
        IpAddr::V6(v) => {
            let o = v.octets();
            u16::from_be_bytes([o[14], o[15]])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_layout() {
        let q = build_query(0x1234);
        assert_eq!(q.len(), 50);
        assert_eq!(&q[13..15], b"CK"); // '*' = 0x2A -> 'C','K'
        assert_eq!(&q[15..17], b"AA");
        assert_eq!(&q[46..48], &[0x00, 0x21]);
    }

    fn entry(name: &str, suffix: u8, group: bool) -> Vec<u8> {
        let mut e = format!("{name:<15}").into_bytes();
        e.push(suffix);
        e.extend_from_slice(if group { &[0x84, 0x00] } else { &[0x04, 0x00] });
        e
    }

    #[test]
    fn parse_typical_windows_reply() {
        let mut r = vec![0x12, 0x34, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        r.push(0x20);
        r.extend(std::iter::repeat_n(b'A', 32));
        r.push(0);
        r.extend_from_slice(&[0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0, 0x00, 0x77]);
        let entries = [
            entry("DESKTOP-7Q2", 0x00, false),
            entry("WORKGROUP", 0x00, true),
            entry("DESKTOP-7Q2", 0x20, false),
            entry("ALICE", 0x03, false),
        ];
        r.push(entries.len() as u8);
        for e in entries {
            r.extend(e);
        }
        r.extend_from_slice(&[0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]);
        let info = parse_response(&r, 0x1234).unwrap();
        assert_eq!(info.name.as_deref(), Some("DESKTOP-7Q2"));
        assert_eq!(info.workgroup.as_deref(), Some("WORKGROUP"));
        assert_eq!(info.user.as_deref(), Some("ALICE"));
        assert!(info.file_server);
        assert_eq!(info.mac.unwrap().to_string(), "00:1A:2B:3C:4D:5E");
        assert!(parse_response(&r, 0x9999).is_none());
        assert!(parse_response(&r[..30], 0x1234).is_none());
    }
}
