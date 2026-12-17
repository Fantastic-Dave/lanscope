//! WS-Discovery (UDP 3702): finds ONVIF IP cameras, Windows computers, and network
//! printers/scanners that announce themselves the Web Services way.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WsdInfo {
    /// Device types without namespace prefixes, e.g. `NetworkVideoTransmitter`, `Computer`.
    pub types: Vec<String>,
    /// ONVIF `name` scope.
    pub name: Option<String>,
    /// ONVIF `hardware` scope (camera model).
    pub hardware: Option<String>,
    /// ONVIF `location` scope.
    pub location: Option<String>,
    pub xaddrs: Vec<String>,
}

impl WsdInfo {
    pub fn is_camera(&self) -> bool {
        self.types.iter().any(|t| t == "NetworkVideoTransmitter")
            || self.xaddrs.iter().any(|x| x.contains("/onvif/"))
    }

    pub fn is_printer(&self) -> bool {
        self.types
            .iter()
            .any(|t| t.starts_with("Print") || t.starts_with("Scan"))
    }

    pub fn is_computer(&self) -> bool {
        self.types.iter().any(|t| t == "Computer")
    }

    /// "Front door (DS-2CD2143G2) — ONVIF camera".
    pub fn summary(&self) -> Option<String> {
        let kind = if self.is_camera() {
            Some("ONVIF camera")
        } else if self.is_printer() {
            Some("WSD printer")
        } else if self.is_computer() {
            Some("Windows computer")
        } else {
            None
        };
        let model = match (&self.name, &self.hardware) {
            (Some(n), Some(h)) if n != h => Some(format!("{n} ({h})")),
            (Some(n), _) => Some(n.clone()),
            (None, Some(h)) => Some(h.clone()),
            _ => None,
        };
        match (model, kind) {
            (Some(m), Some(k)) => Some(format!("{m} — {k}")),
            (Some(m), None) => Some(m),
            (None, Some(k)) => Some(k.to_string()),
            (None, None) => None,
        }
    }

    fn merge(&mut self, other: WsdInfo) {
        for t in other.types {
            if !self.types.contains(&t) {
                self.types.push(t);
            }
        }
        for x in other.xaddrs {
            if !self.xaddrs.contains(&x) {
                self.xaddrs.push(x);
            }
        }
        self.name = self.name.take().or(other.name);
        self.hardware = self.hardware.take().or(other.hardware);
        self.location = self.location.take().or(other.location);
    }
}

const WSD_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);

fn message_id() -> String {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let p = std::process::id() as u128;
    let x = t ^ (p << 64) ^ 0x5a5a_1234_9876_abcd_u128;
    let h = format!("{x:032x}");
    format!(
        "urn:uuid:{}-{}-4{}-a{}-{}",
        &h[0..8],
        &h[8..12],
        &h[13..16],
        &h[17..20],
        &h[20..32]
    )
}

/// A Probe; with `onvif` it asks specifically for cameras, which some only answer to.
pub fn build_probe(onvif: bool) -> String {
    let types = if onvif {
        r#"<d:Types xmlns:dn="http://www.onvif.org/ver10/network/wsdl">dn:NetworkVideoTransmitter</d:Types>"#
    } else {
        ""
    };
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"><s:Header><a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To><a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action><a:MessageID>{}</a:MessageID></s:Header><s:Body><d:Probe>{types}</d:Probe></s:Body></s:Envelope>"#,
        message_id()
    )
}

/// Text of every element whose local name is `local`, ignoring namespace prefixes.
fn elements(xml: &str, local: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(i) = xml[pos..].find('<') {
        let start = pos + i + 1;
        let Some(end) = xml[start..].find('>').map(|e| start + e) else {
            break;
        };
        let tag = &xml[start..end];
        pos = end + 1;
        if tag.starts_with('/') || tag.starts_with('?') || tag.ends_with('/') {
            continue;
        }
        let name = tag.split_whitespace().next().unwrap_or("");
        let lname = name.rsplit(':').next().unwrap_or(name);
        if lname != local {
            continue;
        }
        let close = format!("</{name}>");
        if let Some(c) = xml[pos..].find(&close) {
            out.push(xml[pos..pos + c].trim().to_string());
            pos += c + close.len();
        }
    }
    out
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn parse_probe_match(xml: &str) -> Option<WsdInfo> {
    if !xml.contains("ProbeMatch") {
        return None;
    }
    let mut info = WsdInfo::default();
    for t in elements(xml, "Types") {
        for ty in t.split_whitespace() {
            let local = ty.rsplit(':').next().unwrap_or(ty).to_string();
            if !info.types.contains(&local) {
                info.types.push(local);
            }
        }
    }
    for scopes in elements(xml, "Scopes") {
        for scope in scopes.split_whitespace() {
            let lower = scope.to_ascii_lowercase();
            let value = |key: &str| -> Option<String> {
                let marker = format!("onvif.org/{key}/");
                lower
                    .find(&marker)
                    .map(|i| percent_decode(&scope[i + marker.len()..]))
                    .filter(|v| !v.is_empty())
            };
            info.name = info.name.take().or_else(|| value("name"));
            info.hardware = info.hardware.take().or_else(|| value("hardware"));
            info.location = info.location.take().or_else(|| value("location"));
        }
    }
    for x in elements(xml, "XAddrs") {
        info.xaddrs.extend(x.split_whitespace().map(String::from));
    }
    Some(info)
}

/// Multicast Probes and collect answers per source address for `listen`.
pub async fn discover(listen: Duration) -> HashMap<IpAddr, WsdInfo> {
    let mut found: HashMap<IpAddr, WsdInfo> = HashMap::new();
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
        return found;
    };
    let _ = sock.set_multicast_ttl_v4(2);
    let dst = SocketAddr::from((WSD_ADDR, 3702));
    for onvif in [false, true] {
        let _ = sock.send_to(build_probe(onvif).as_bytes(), dst).await;
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    let mut buf = vec![0u8; 16 * 1024];
    let deadline = tokio::time::Instant::now() + listen;
    while let Ok(Ok((n, from))) = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await
    {
        if let Some(info) = parse_probe_match(&String::from_utf8_lossy(&buf[..n])) {
            found.entry(from.ip()).or_default().merge(info);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAMERA: &str = r#"<?xml version="1.0"?><SOAP-ENV:Envelope xmlns:SOAP-ENV="http://www.w3.org/2003/05/soap-envelope" xmlns:wsdd="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl" xmlns:tds="http://www.onvif.org/ver10/device/wsdl"><SOAP-ENV:Body><wsdd:ProbeMatches><wsdd:ProbeMatch><wsdd:Types>dn:NetworkVideoTransmitter tds:Device</wsdd:Types><wsdd:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/Front%20Door onvif://www.onvif.org/hardware/DS-2CD2143G2-I onvif://www.onvif.org/location/city/hangzhou</wsdd:Scopes><wsdd:XAddrs>http://192.168.1.64/onvif/device_service</wsdd:XAddrs></wsdd:ProbeMatch></wsdd:ProbeMatches></SOAP-ENV:Body></SOAP-ENV:Envelope>"#;

    #[test]
    fn parses_onvif_camera() {
        let i = parse_probe_match(CAMERA).unwrap();
        assert!(i.is_camera());
        assert_eq!(i.types, vec!["NetworkVideoTransmitter", "Device"]);
        assert_eq!(i.name.as_deref(), Some("Front Door"));
        assert_eq!(i.hardware.as_deref(), Some("DS-2CD2143G2-I"));
        assert_eq!(i.location.as_deref(), Some("city/hangzhou"));
        assert_eq!(
            i.summary().as_deref(),
            Some("Front Door (DS-2CD2143G2-I) — ONVIF camera")
        );
    }

    #[test]
    fn parses_windows_pc() {
        let xml = r#"<soap:Envelope><soap:Body><wsd:ProbeMatches><wsd:ProbeMatch><wsd:Types>wsdp:Device pub:Computer</wsd:Types><wsd:XAddrs>http://192.168.1.20:5357/abc</wsd:XAddrs></wsd:ProbeMatch></wsd:ProbeMatches></soap:Body></soap:Envelope>"#;
        let i = parse_probe_match(xml).unwrap();
        assert!(i.is_computer() && !i.is_camera());
        assert_eq!(i.summary().as_deref(), Some("Windows computer"));
        assert!(parse_probe_match("<Probe/>").is_none());
    }

    #[test]
    fn probe_is_well_formed() {
        let p = build_probe(true);
        assert!(p.contains("<d:Probe><d:Types"));
        assert!(p.contains("urn:uuid:"));
        assert_eq!(elements(&p, "Action").len(), 1);
    }
}
