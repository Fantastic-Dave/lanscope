//! Minimal SNMP v2c/v1 client: reads the standard `system` group
//! (sysDescr, sysUpTime, sysContact, sysName, sysLocation).
//!
//! Printers, switches, routers, NAS boxes and UPS cards usually answer the
//! read-only community `public`, which tells you exactly what the device is.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SnmpInfo {
    pub name: Option<String>,
    pub description: Option<String>,
    pub location: Option<String>,
    pub contact: Option<String>,
    pub uptime_secs: Option<u64>,
}

impl SnmpInfo {
    fn is_empty(&self) -> bool {
        self.name.is_none() && self.description.is_none() && self.uptime_secs.is_none()
    }
}

const SYS_DESCR: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 1, 0];
const SYS_UPTIME: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 3, 0];
const SYS_CONTACT: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 4, 0];
const SYS_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 5, 0];
const SYS_LOCATION: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 6, 0];
const OIDS: [&[u32]; 5] = [SYS_DESCR, SYS_UPTIME, SYS_CONTACT, SYS_NAME, SYS_LOCATION];

// ── BER encoding ────────────────────────────────────────────────────────────

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .iter()
            .copied()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(body);
    out
}

fn int(v: i64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    // Minimal two's-complement encoding.
    let mut start = 0;
    while start < 7
        && ((bytes[start] == 0x00 && bytes[start + 1] & 0x80 == 0)
            || (bytes[start] == 0xFF && bytes[start + 1] & 0x80 != 0))
    {
        start += 1;
    }
    tlv(0x02, &bytes[start..])
}

fn oid(parts: &[u32]) -> Vec<u8> {
    let mut body = vec![(parts[0] * 40 + parts[1]) as u8];
    for &p in &parts[2..] {
        let mut stack = vec![(p & 0x7F) as u8];
        let mut v = p >> 7;
        while v > 0 {
            stack.push(0x80 | (v & 0x7F) as u8);
            v >>= 7;
        }
        body.extend(stack.iter().rev());
    }
    tlv(0x06, &body)
}

/// Build a GetRequest for the system group. `version`: 0 = v1, 1 = v2c.
pub fn build_get(version: i64, community: &str, request_id: i32) -> Vec<u8> {
    let varbinds: Vec<u8> = OIDS
        .iter()
        .flat_map(|o| tlv(0x30, &[oid(o), vec![0x05, 0x00]].concat()))
        .collect();
    let pdu = tlv(
        0xA0,
        &[int(request_id as i64), int(0), int(0), tlv(0x30, &varbinds)].concat(),
    );
    tlv(
        0x30,
        &[int(version), tlv(0x04, community.as_bytes()), pdu].concat(),
    )
}

// ── BER decoding ────────────────────────────────────────────────────────────

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    fn done(&self) -> bool {
        self.pos >= self.buf.len()
    }

    /// Read one TLV, returning (tag, value bytes).
    fn next(&mut self) -> Option<(u8, &'a [u8])> {
        let tag = *self.buf.get(self.pos)?;
        let first = *self.buf.get(self.pos + 1)? as usize;
        let mut p = self.pos + 2;
        let len = if first & 0x80 == 0 {
            first
        } else {
            let n = first & 0x7F;
            if n == 0 || n > 4 {
                return None;
            }
            let mut l = 0usize;
            for _ in 0..n {
                l = (l << 8) | *self.buf.get(p)? as usize;
                p += 1;
            }
            l
        };
        let value = self.buf.get(p..p + len)?;
        self.pos = p + len;
        Some((tag, value))
    }
}

fn decode_oid(b: &[u8]) -> Vec<u32> {
    let Some(&first) = b.first() else {
        return vec![];
    };
    let mut out = vec![(first / 40) as u32, (first % 40) as u32];
    let mut v = 0u32;
    for &byte in &b[1..] {
        v = (v << 7) | (byte & 0x7F) as u32;
        if byte & 0x80 == 0 {
            out.push(v);
            v = 0;
        }
    }
    out
}

fn decode_uint(b: &[u8]) -> u64 {
    b.iter().fold(0u64, |acc, x| (acc << 8) | *x as u64)
}

fn clean_text(b: &[u8]) -> Option<String> {
    let s: String = String::from_utf8_lossy(b)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    (!s.is_empty()).then(|| s.chars().take(200).collect())
}

/// Parse a GetResponse. Returns `None` if it is not a response to `request_id`.
pub fn parse_response(buf: &[u8], request_id: i32) -> Option<SnmpInfo> {
    let (tag, msg) = Reader::new(buf).next()?;
    if tag != 0x30 {
        return None;
    }
    let mut r = Reader::new(msg);
    let _version = r.next()?;
    let _community = r.next()?;
    let (pdu_tag, pdu) = r.next()?;
    if pdu_tag != 0xA2 {
        return None;
    }
    let mut p = Reader::new(pdu);
    let (_, rid) = p.next()?;
    if decode_uint(rid) as i64 != request_id as i64 {
        return None;
    }
    let (_, err) = p.next()?;
    if decode_uint(err) != 0 {
        return None; // v1 agents fail the whole request if one OID is missing
    }
    let _err_index = p.next()?;
    let (_, varbinds) = p.next()?;

    let mut info = SnmpInfo::default();
    let mut vb = Reader::new(varbinds);
    while !vb.done() {
        let (_, pair) = vb.next()?;
        let mut pr = Reader::new(pair);
        let (_, o) = pr.next()?;
        let (vtag, value) = pr.next()?;
        let o = decode_oid(o);
        match (o.as_slice(), vtag) {
            (SYS_DESCR, 0x04) => info.description = clean_text(value),
            (SYS_NAME, 0x04) => info.name = clean_text(value),
            (SYS_LOCATION, 0x04) => info.location = clean_text(value),
            (SYS_CONTACT, 0x04) => info.contact = clean_text(value),
            (SYS_UPTIME, 0x43) => info.uptime_secs = Some(decode_uint(value) / 100),
            _ => {} // NULL, noSuchObject (0x80) etc.
        }
    }
    (!info.is_empty()).then_some(info)
}

/// Query a host's system group with `community`, trying SNMP v2c then v1.
pub async fn query(ip: IpAddr, community: &str, wait: Duration) -> Option<SnmpInfo> {
    let bind = if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = UdpSocket::bind(bind).await.ok()?;
    let dst = SocketAddr::new(ip, 161);
    let mut buf = vec![0u8; 4096];
    let base = (std::process::id() as i32 & 0x3FFF) << 16;
    for (i, version) in [1i64, 0].into_iter().enumerate() {
        let rid = base | ((i as i32 + 1) * 0x100) | (low_byte(ip) as i32);
        let req = build_get(version, community, rid);
        sock.send_to(&req, dst).await.ok()?;
        let deadline = tokio::time::Instant::now() + wait / 2;
        while let Ok(Ok((n, from))) =
            tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await
        {
            if from.ip() == ip {
                if let Some(info) = parse_response(&buf[..n], rid) {
                    return Some(info);
                }
            }
        }
    }
    None
}

fn low_byte(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(v) => v.octets()[3],
        IpAddr::V6(v) => v.octets()[15],
    }
}

/// "3d 4h 12m" style uptime.
pub fn format_uptime(secs: u64) -> String {
    let (d, h, m) = (secs / 86400, (secs % 86400) / 3600, (secs % 3600) / 60);
    match (d, h) {
        (0, 0) => format!("{m}m"),
        (0, _) => format!("{h}h {m}m"),
        _ => format!("{d}d {h}h {m}m"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_known_request() {
        // A v2c GetRequest for sysDescr.0 with community "public" and request-id 1 is
        // a well-known byte sequence; check the parts we build match it.
        assert_eq!(oid(SYS_DESCR), vec![0x06, 0x08, 0x2B, 6, 1, 2, 1, 1, 1, 0]);
        assert_eq!(int(1), vec![0x02, 0x01, 0x01]);
        assert_eq!(int(128), vec![0x02, 0x02, 0x00, 0x80]);
        assert_eq!(int(-1), vec![0x02, 0x01, 0xFF]);
        assert_eq!(
            oid(&[1, 3, 6, 1, 4, 1, 311]),
            vec![0x06, 0x07, 0x2B, 6, 1, 4, 1, 0x82, 0x37]
        );
        let req = build_get(1, "public", 1);
        assert_eq!(req[0], 0x30);
        assert_eq!(&req[2..5], &[0x02, 0x01, 0x01]); // version v2c
        assert_eq!(&req[5..13], b"\x04\x06public");
    }

    #[test]
    fn long_lengths() {
        let body = vec![0u8; 300];
        let t = tlv(0x04, &body);
        assert_eq!(&t[..4], &[0x04, 0x82, 0x01, 0x2C]);
        let mut r = Reader::new(&t);
        assert_eq!(r.next().unwrap().1.len(), 300);
    }

    fn response(rid: i32, error: i64) -> Vec<u8> {
        let vb = |o: &[u32], v: Vec<u8>| tlv(0x30, &[oid(o), v].concat());
        let varbinds = [
            vb(SYS_DESCR, tlv(0x04, b"HP LaserJet Pro M404dn\r\n")),
            vb(SYS_UPTIME, tlv(0x43, &[0x01, 0x00, 0x00, 0x00])),
            vb(SYS_CONTACT, tlv(0x80, &[])),
            vb(SYS_NAME, tlv(0x04, b"NPI3A2F11")),
            vb(SYS_LOCATION, tlv(0x04, b"Office")),
        ]
        .concat();
        let pdu = tlv(
            0xA2,
            &[int(rid as i64), int(error), int(0), tlv(0x30, &varbinds)].concat(),
        );
        tlv(0x30, &[int(1), tlv(0x04, b"public"), pdu].concat())
    }

    #[test]
    fn parses_response() {
        let info = parse_response(&response(0x1234, 0), 0x1234).unwrap();
        assert_eq!(info.description.as_deref(), Some("HP LaserJet Pro M404dn"));
        assert_eq!(info.name.as_deref(), Some("NPI3A2F11"));
        assert_eq!(info.location.as_deref(), Some("Office"));
        assert_eq!(info.contact, None);
        assert_eq!(info.uptime_secs, Some(0x0100_0000 / 100));
        assert!(parse_response(&response(0x1234, 0), 0x9999).is_none());
        assert!(parse_response(&response(0x1234, 2), 0x1234).is_none());
        assert!(parse_response(&[0x30, 0x05, 1, 2], 1).is_none());
    }

    #[test]
    fn uptime_format() {
        assert_eq!(format_uptime(59), "0m");
        assert_eq!(format_uptime(3 * 3600 + 120), "3h 2m");
        assert_eq!(format_uptime(2 * 86400 + 3600), "2d 1h 0m");
    }
}
