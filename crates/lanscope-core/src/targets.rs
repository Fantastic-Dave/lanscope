//! Parsing of scan targets: CIDR blocks, ranges, single addresses and hostnames.
//!
//! Supported forms (separate several with commas, spaces or new lines):
//!
//! * `192.168.1.0/24`           – CIDR block (network & broadcast skipped for /0–/30)
//! * `192.168.1.10-192.168.1.50` – full range
//! * `192.168.1.10-50`           – short range (last octet)
//! * `192.168.1.*`               – wildcard last octet (1–254)
//! * `10.0.0.5`, `fe80::1`       – single address
//! * `nas.local`                 – hostname (resolved with the system resolver)

use ipnet::{IpNet, Ipv4Net};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};

/// Refuse to expand more than this many addresses (a /12) so a typo can't eat all memory.
pub const MAX_TARGETS: usize = 1 << 20;

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum TargetError {
    #[error("could not understand target '{0}'")]
    Invalid(String),
    #[error("range '{0}' ends before it starts")]
    Reversed(String),
    #[error("could not resolve host '{0}'")]
    Unresolved(String),
    #[error("target list expands to more than {MAX_TARGETS} addresses; narrow the range")]
    TooMany,
    #[error("no targets given")]
    Empty,
}

/// Parse a free-form target specification into a de-duplicated, sorted list of addresses.
pub fn parse_targets(spec: &str) -> Result<Vec<IpAddr>, TargetError> {
    let mut out: Vec<IpAddr> = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |ip: IpAddr, out: &mut Vec<IpAddr>| -> Result<(), TargetError> {
        if seen.insert(ip) {
            out.push(ip);
            if out.len() > MAX_TARGETS {
                return Err(TargetError::TooMany);
            }
        }
        Ok(())
    };

    for token in spec
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        for ip in expand_token(token)? {
            push(ip, &mut out)?;
        }
    }
    if out.is_empty() {
        return Err(TargetError::Empty);
    }
    out.sort();
    Ok(out)
}

fn expand_token(token: &str) -> Result<Vec<IpAddr>, TargetError> {
    let invalid = || TargetError::Invalid(token.to_string());

    // CIDR
    if token.contains('/') {
        let net: IpNet = token.parse().map_err(|_| invalid())?;
        return match net {
            IpNet::V4(n) => {
                if n.prefix_len() < 12 {
                    return Err(TargetError::TooMany);
                }
                Ok(v4_hosts(n).map(IpAddr::V4).collect())
            }
            IpNet::V6(n) => {
                if n.prefix_len() < 108 {
                    return Err(TargetError::TooMany);
                }
                Ok(n.hosts().map(IpAddr::V6).collect())
            }
        };
    }

    // Wildcard: 192.168.1.*
    if let Some(prefix) = token.strip_suffix(".*") {
        let base: Ipv4Addr = format!("{prefix}.0").parse().map_err(|_| invalid())?;
        let o = base.octets();
        return Ok((1..=254)
            .map(|d| IpAddr::V4(Ipv4Addr::new(o[0], o[1], o[2], d)))
            .collect());
    }

    // Single address
    if let Ok(ip) = token.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }

    // IPv4 range: a.b.c.d-e.f.g.h  or  a.b.c.d-h
    if let Some((start, end)) = token.split_once('-') {
        if let Ok(start) = start.trim().parse::<Ipv4Addr>() {
            let end_ip = match end.trim().parse::<Ipv4Addr>() {
                Ok(e) => e,
                Err(_) => {
                    let last: u8 = end.trim().parse().map_err(|_| invalid())?;
                    let o = start.octets();
                    Ipv4Addr::new(o[0], o[1], o[2], last)
                }
            };
            let (s, e) = (u32::from(start), u32::from(end_ip));
            if e < s {
                return Err(TargetError::Reversed(token.to_string()));
            }
            if (e - s) as usize >= MAX_TARGETS {
                return Err(TargetError::TooMany);
            }
            return Ok((s..=e).map(|n| IpAddr::V4(Ipv4Addr::from(n))).collect());
        }
    }

    // Hostname
    if token
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
        && token.chars().any(|c| c.is_ascii_alphabetic())
    {
        let addrs: Vec<IpAddr> = (token, 0)
            .to_socket_addrs()
            .map_err(|_| TargetError::Unresolved(token.to_string()))?
            .map(|sa| sa.ip())
            .filter(|ip| ip.is_ipv4())
            .take(1)
            .collect();
        if addrs.is_empty() {
            return Err(TargetError::Unresolved(token.to_string()));
        }
        return Ok(addrs);
    }

    Err(invalid())
}

/// Usable host addresses in an IPv4 network.
fn v4_hosts(net: Ipv4Net) -> impl Iterator<Item = Ipv4Addr> {
    let start = u32::from(net.network());
    let end = u32::from(net.broadcast());
    let (s, e) = if net.prefix_len() >= 31 {
        (start, end)
    } else {
        (start + 1, end - 1)
    };
    (s..=e).map(Ipv4Addr::from)
}

/// Turn a sorted list of addresses back into a compact human string, e.g. for window titles.
pub fn summarize(ips: &[IpAddr]) -> String {
    match ips {
        [] => "nothing".into(),
        [one] => one.to_string(),
        [first, .., last] => format!("{first} – {last} ({} addresses)", ips.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn cidr() {
        let t = parse_targets("192.168.1.0/24").unwrap();
        assert_eq!(t.len(), 254);
        assert_eq!(t[0], v4("192.168.1.1"));
        assert_eq!(*t.last().unwrap(), v4("192.168.1.254"));
        assert_eq!(parse_targets("10.0.0.0/31").unwrap().len(), 2);
        assert_eq!(parse_targets("10.0.0.7/32").unwrap(), vec![v4("10.0.0.7")]);
    }

    #[test]
    fn ranges() {
        assert_eq!(parse_targets("10.0.0.1-10.0.0.10").unwrap().len(), 10);
        assert_eq!(parse_targets("10.0.0.250-10.0.1.5").unwrap().len(), 12);
        assert_eq!(parse_targets("10.0.0.5-9").unwrap().len(), 5);
        assert_eq!(parse_targets("10.0.0.*").unwrap().len(), 254);
        assert!(matches!(
            parse_targets("10.0.0.9-5"),
            Err(TargetError::Reversed(_))
        ));
    }

    #[test]
    fn mixed_and_dedup() {
        let t = parse_targets("10.0.0.3, 10.0.0.1-3\n10.0.0.2;fe80::1").unwrap();
        assert_eq!(t.len(), 4);
    }

    #[test]
    fn errors() {
        assert_eq!(parse_targets("  "), Err(TargetError::Empty));
        assert_eq!(parse_targets("10.0.0.0/4"), Err(TargetError::TooMany));
        assert!(matches!(
            parse_targets("10.0.0.300"),
            Err(TargetError::Invalid(_))
        ));
    }

    #[test]
    fn localhost_resolves() {
        let t = parse_targets("localhost").unwrap();
        assert!(t[0].is_loopback());
    }
}
