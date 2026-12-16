//! Multicast DNS (Bonjour / Avahi) reverse lookups.
//!
//! Macs, iPhones, Linux machines running Avahi, Chromecasts, printers and many IoT
//! devices publish a `name.local` host name over mDNS even when the router's DNS has
//! never heard of them. We send a "legacy unicast" PTR query straight to the host's
//! port 5353; responders answer back to our source port (RFC 6762 §6.7).

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

/// `4.3.2.1.in-addr.arpa` / nibble form for IPv6.
pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut s = String::new();
            for b in v6.octets().iter().rev() {
                s.push_str(&format!("{:x}.{:x}.", b & 0xF, b >> 4));
            }
            s.push_str("ip6.arpa");
            s
        }
    }
}

pub fn build_query(id: u16, name: &str) -> Vec<u8> {
    let mut p = Vec::with_capacity(64);
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]); // flags, QD=1
    for label in name.split('.') {
        p.push(label.len() as u8);
        p.extend_from_slice(label.as_bytes());
    }
    p.push(0);
    p.extend_from_slice(&[0x00, 0x0C]); // PTR
    p.extend_from_slice(&[0x00, 0x01]); // IN (unicast-response bit not needed for legacy queries)
    p
}

/// Read a (possibly compressed) domain name starting at `pos`. Returns the name and the
/// offset just past it in the original stream.
fn read_name(buf: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut end = None;
    for _ in 0..64 {
        let len = *buf.get(pos)? as usize;
        if len == 0 {
            end.get_or_insert(pos + 1);
            return Some((labels.join("."), end.unwrap()));
        }
        if len & 0xC0 == 0xC0 {
            let ptr = ((len & 0x3F) << 8) | *buf.get(pos + 1)? as usize;
            end.get_or_insert(pos + 2);
            pos = ptr;
            continue;
        }
        let label = buf.get(pos + 1..pos + 1 + len)?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        pos += 1 + len;
    }
    None
}

/// Extract the first PTR answer from a DNS response.
pub fn parse_ptr_response(buf: &[u8]) -> Option<String> {
    if buf.len() < 12 || buf[2] & 0x80 == 0 {
        return None; // not a response
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        pos = read_name(buf, pos)?.1 + 4;
    }
    for _ in 0..an {
        let (_, after) = read_name(buf, pos)?;
        let rtype = u16::from_be_bytes([*buf.get(after)?, *buf.get(after + 1)?]);
        let rdlen = u16::from_be_bytes([*buf.get(after + 8)?, *buf.get(after + 9)?]) as usize;
        let rdata = after + 10;
        if rtype == 12 {
            let (name, _) = read_name(buf, rdata)?;
            let name = name.trim_end_matches('.').to_string();
            if !name.is_empty() {
                return Some(name);
            }
        }
        pos = rdata + rdlen;
    }
    None
}

pub async fn lookup(ip: IpAddr, wait: Duration) -> Option<String> {
    let bind = if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = UdpSocket::bind(bind).await.ok()?;
    let id = (std::process::id() as u16) ^ 0x5353;
    let q = build_query(id, &reverse_name(ip));
    let dst = SocketAddr::new(ip, 5353);
    let mut buf = vec![0u8; 2048];
    for _ in 0..2 {
        sock.send_to(&q, dst).await.ok()?;
        let deadline = tokio::time::Instant::now() + wait / 2;
        while let Ok(Ok((n, from))) =
            tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await
        {
            if from.ip() == ip {
                if let Some(name) = parse_ptr_response(&buf[..n]) {
                    return Some(name);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_names() {
        assert_eq!(
            reverse_name("192.168.1.20".parse().unwrap()),
            "20.1.168.192.in-addr.arpa"
        );
        assert!(reverse_name("::1".parse().unwrap()).starts_with("1.0.0.0.0.0"));
    }

    #[test]
    fn parses_compressed_answer() {
        let q = build_query(7, "20.1.168.192.in-addr.arpa");
        let mut r = q.clone();
        r[2] = 0x84; // response, authoritative
        r[7] = 1; // ANCOUNT = 1
                  // answer: name = pointer to question (offset 12), type PTR, class IN, TTL, rdata
        let mut rdata = Vec::new();
        for l in ["Daves-MacBook-Air", "local"] {
            rdata.push(l.len() as u8);
            rdata.extend_from_slice(l.as_bytes());
        }
        rdata.push(0);
        r.extend_from_slice(&[0xC0, 12, 0x00, 0x0C, 0x80, 0x01, 0, 0, 0x00, 0x78]);
        r.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        r.extend(rdata);
        assert_eq!(
            parse_ptr_response(&r).as_deref(),
            Some("Daves-MacBook-Air.local")
        );
        assert!(parse_ptr_response(&q).is_none()); // a query, not a response
    }
}
