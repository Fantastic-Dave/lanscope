//! UPnP / SSDP device discovery.
//!
//! Smart TVs, media servers, routers, NAS boxes, printers and game consoles announce
//! themselves with SSDP. A single multicast M-SEARCH collects their description URLs;
//! each description XML gives a friendly name, manufacturer and model.

use crate::probe;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpnpInfo {
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub device_type: Option<String>,
}

impl UpnpInfo {
    /// "Samsung Q60 Series (55)" style summary.
    pub fn summary(&self) -> Option<String> {
        let model = match (&self.manufacturer, &self.model) {
            (Some(m), Some(md)) if md.to_lowercase().starts_with(&m.to_lowercase()) => {
                Some(md.clone())
            }
            (Some(m), Some(md)) => Some(format!("{m} {md}")),
            (None, Some(md)) => Some(md.clone()),
            (Some(m), None) => Some(m.clone()),
            (None, None) => None,
        };
        match (&self.friendly_name, model) {
            (Some(f), Some(m)) if f.contains(&m) => Some(f.clone()),
            (Some(f), Some(m)) => Some(format!("{f} ({m})")),
            (Some(f), None) => Some(f.clone()),
            (None, m) => m,
        }
    }
}

const SSDP_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);

/// Multicast an M-SEARCH and collect `LOCATION` URLs per responding IP for `listen`.
pub async fn discover(listen: Duration) -> HashMap<IpAddr, Vec<String>> {
    let mut found: HashMap<IpAddr, Vec<String>> = HashMap::new();
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
        return found;
    };
    let _ = sock.set_multicast_ttl_v4(2);
    let mx = listen.as_secs().clamp(1, 5);
    let msg = format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: {mx}\r\nST: ssdp:all\r\nUSER-AGENT: LanScope/{} UPnP/1.1\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    let dst = SocketAddr::from((SSDP_ADDR, 1900));
    // Twice, in case the first is lost on Wi-Fi.
    for _ in 0..2 {
        let _ = sock.send_to(msg.as_bytes(), dst).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut buf = vec![0u8; 2048];
    let deadline = tokio::time::Instant::now() + listen;
    while let Ok(Ok((n, from))) = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await
    {
        if let Some(loc) = parse_location(&buf[..n]) {
            let list = found.entry(from.ip()).or_default();
            if !list.contains(&loc) {
                list.push(loc);
            }
        }
    }
    found
}

pub fn parse_location(packet: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(packet);
    text.lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("location"))
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| v.starts_with("http://"))
}

/// Split `http://host:port/path` into (port, path). Only plain HTTP is used by UPnP.
pub fn split_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || authority.starts_with('[') => {
            (h.to_string(), p.parse().ok()?)
        }
        _ => (authority.to_string(), 80),
    };
    Some((host.trim_matches(['[', ']']).to_string(), port, path))
}

/// Fetch and parse a device description. Only fetches from the device's own address.
pub async fn describe(ip: IpAddr, locations: &[String], wait: Duration) -> Option<UpnpInfo> {
    for url in locations {
        let Some((_, port, path)) = split_url(url) else {
            continue;
        };
        let Some(body) = probe::http_get(ip, port, &path, wait).await else {
            continue;
        };
        let info = parse_description(&body);
        if info.friendly_name.is_some() || info.model.is_some() {
            return Some(info);
        }
    }
    None
}

fn tag_text(xml: &str, tag: &str) -> Option<String> {
    let lower = xml.to_ascii_lowercase();
    let open = format!("<{}", tag.to_ascii_lowercase());
    let mut search = 0;
    while let Some(i) = lower[search..].find(&open) {
        let start = search + i;
        let after = start + open.len();
        // Make sure it's exactly this tag (`<model` must not match `<modelName`).
        match lower.as_bytes().get(after) {
            Some(b'>') | Some(b' ') => {}
            _ => {
                search = after;
                continue;
            }
        }
        let gt = lower[after..].find('>')? + after + 1;
        let close = lower[gt..].find(&format!("</{}", tag.to_ascii_lowercase()))? + gt;
        let text = xml[gt..close]
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'");
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        return (!text.is_empty()).then(|| text.chars().take(120).collect());
    }
    None
}

pub fn parse_description(xml: &str) -> UpnpInfo {
    let model = match (tag_text(xml, "modelName"), tag_text(xml, "modelNumber")) {
        (Some(n), Some(num)) if !n.contains(&num) => Some(format!("{n} {num}")),
        (n, num) => n.or(num),
    };
    UpnpInfo {
        friendly_name: tag_text(xml, "friendlyName"),
        manufacturer: tag_text(xml, "manufacturer"),
        model,
        device_type: tag_text(xml, "deviceType").map(|t| {
            // urn:schemas-upnp-org:device:MediaRenderer:1 -> MediaRenderer
            t.split(':').rev().nth(1).unwrap_or(&t).to_string()
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><device>
<deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
<friendlyName>[TV] Living Room</friendlyName>
<manufacturer>Samsung Electronics</manufacturer>
<modelName>QE55Q60T</modelName><modelNumber>AllShare1.0</modelNumber>
</device></root>"#;

    #[test]
    fn parses_description() {
        let i = parse_description(XML);
        assert_eq!(i.friendly_name.as_deref(), Some("[TV] Living Room"));
        assert_eq!(i.manufacturer.as_deref(), Some("Samsung Electronics"));
        assert_eq!(i.model.as_deref(), Some("QE55Q60T AllShare1.0"));
        assert_eq!(i.device_type.as_deref(), Some("MediaRenderer"));
        assert_eq!(
            i.summary().as_deref(),
            Some("[TV] Living Room (Samsung Electronics QE55Q60T AllShare1.0)")
        );
    }

    #[test]
    fn location_and_urls() {
        let p = b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLocation: http://192.168.1.1:49152/rootDesc.xml\r\nST: upnp:rootdevice\r\n\r\n";
        let loc = parse_location(p).unwrap();
        assert_eq!(
            split_url(&loc),
            Some(("192.168.1.1".into(), 49152, "/rootDesc.xml".into()))
        );
        assert_eq!(
            split_url("http://10.0.0.2/desc.xml"),
            Some(("10.0.0.2".into(), 80, "/desc.xml".into()))
        );
        assert_eq!(split_url("https://x/y"), None);
    }

    #[test]
    fn exact_tag_match() {
        let xml = "<modelName>A</modelName><model>B</model>";
        assert_eq!(tag_text(xml, "model").as_deref(), Some("B"));
    }
}
