//! Comparing two scans: which devices joined, which left, and what changed.

use crate::inventory::host_key;
use crate::model::Host;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize)]
pub struct HostChange {
    pub after: Host,
    pub changes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ScanDiff {
    /// Up now, not up before.
    pub joined: Vec<Host>,
    /// Up before, not up now.
    pub left: Vec<Host>,
    /// Up in both, with differences.
    pub changed: Vec<HostChange>,
    pub unchanged: usize,
}

impl ScanDiff {
    pub fn is_empty(&self) -> bool {
        self.joined.is_empty() && self.left.is_empty() && self.changed.is_empty()
    }

    /// One line per event, for terminals, logs and notifications.
    pub fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        for h in &self.joined {
            out.push(format!("+ joined  {}", describe(h)));
        }
        for h in &self.left {
            out.push(format!("- left    {}", describe(h)));
        }
        for c in &self.changed {
            out.push(format!(
                "~ changed {}: {}",
                describe(&c.after),
                c.changes.join("; ")
            ));
        }
        out
    }

    /// "2 joined, 1 left, 3 changed".
    pub fn headline(&self) -> String {
        let mut parts = Vec::new();
        if !self.joined.is_empty() {
            parts.push(format!("{} joined", self.joined.len()));
        }
        if !self.left.is_empty() {
            parts.push(format!("{} left", self.left.len()));
        }
        if !self.changed.is_empty() {
            parts.push(format!("{} changed", self.changed.len()));
        }
        if parts.is_empty() {
            "no changes".into()
        } else {
            parts.join(", ")
        }
    }
}

/// "192.168.1.20 NAS (00:11:32:AA:BB:CC, Synology)".
pub fn describe(h: &Host) -> String {
    let mut s = h.ip.to_string();
    if let Some(n) = h.display_name() {
        s.push(' ');
        s.push_str(n);
    }
    let extra: Vec<String> = [h.mac.map(|m| m.to_string()), h.vendor.clone()]
        .into_iter()
        .flatten()
        .collect();
    if !extra.is_empty() {
        s.push_str(&format!(" ({})", extra.join(", ")));
    }
    s
}

fn set<T: Ord + Clone>(v: impl IntoIterator<Item = T>) -> BTreeSet<T> {
    v.into_iter().collect()
}

fn changes(a: &Host, b: &Host) -> Vec<String> {
    let mut out = Vec::new();
    if a.ip != b.ip {
        out.push(format!("address {} → {}", a.ip, b.ip));
    }
    if a.found_name() != b.found_name() && b.found_name().is_some() {
        out.push(format!(
            "name {} → {}",
            a.found_name().unwrap_or("(none)"),
            b.found_name().unwrap_or("(none)")
        ));
    }
    let (pa, pb) = (
        set(a.open_ports.iter().map(|p| p.port)),
        set(b.open_ports.iter().map(|p| p.port)),
    );
    let opened: Vec<String> = pb.difference(&pa).map(u16::to_string).collect();
    let closed: Vec<String> = pa.difference(&pb).map(u16::to_string).collect();
    if !opened.is_empty() {
        out.push(format!("ports opened {}", opened.join(",")));
    }
    if !closed.is_empty() {
        out.push(format!("ports closed {}", closed.join(",")));
    }
    let (sa, sb) = (
        set(a.shares.iter().map(|s| s.name.clone())),
        set(b.shares.iter().map(|s| s.name.clone())),
    );
    let added: Vec<String> = sb.difference(&sa).cloned().collect();
    let removed: Vec<String> = sa.difference(&sb).cloned().collect();
    if !added.is_empty() {
        out.push(format!("new shares {}", added.join(",")));
    }
    if !removed.is_empty() {
        out.push(format!("shares removed {}", removed.join(",")));
    }
    if a.http_title != b.http_title && a.http_title.is_some() && b.http_title.is_some() {
        out.push(format!(
            "web title \"{}\" → \"{}\"",
            a.http_title.as_deref().unwrap_or(""),
            b.http_title.as_deref().unwrap_or("")
        ));
    }
    out
}

/// Compare two scans. Devices are matched by MAC address when known, else by IP.
pub fn diff(before: &[Host], after: &[Host]) -> ScanDiff {
    let index = |hosts: &[Host]| -> BTreeMap<String, Host> {
        hosts
            .iter()
            .filter(|h| h.alive)
            .map(|h| (host_key(h), h.clone()))
            .collect()
    };
    let (a, b) = (index(before), index(after));
    let mut d = ScanDiff::default();
    for (k, h) in &b {
        match a.get(k) {
            None => d.joined.push(h.clone()),
            Some(old) => {
                let c = changes(old, h);
                if c.is_empty() {
                    d.unchanged += 1;
                } else {
                    d.changed.push(HostChange {
                        after: h.clone(),
                        changes: c,
                    });
                }
            }
        }
    }
    for (k, h) in &a {
        if !b.contains_key(k) {
            d.left.push(h.clone());
        }
    }
    d.joined.sort_by_key(|h| h.ip);
    d.left.sort_by_key(|h| h.ip);
    d.changed.sort_by_key(|c| c.after.ip);
    d
}

/// Load a JSON results file written by LanScope.
pub fn load_results(path: &std::path::Path) -> anyhow::Result<Vec<Host>> {
    let bytes = std::fs::read(path)?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::OpenPort;

    fn host(ip: &str, mac: &str, ports: &[u16]) -> Host {
        let mut h = Host::new(ip.parse().unwrap());
        h.alive = true;
        h.set_mac(mac.parse().unwrap());
        h.open_ports = ports
            .iter()
            .map(|&port| OpenPort {
                port,
                service: String::new(),
                banner: None,
            })
            .collect();
        h
    }

    #[test]
    fn joins_leaves_and_changes() {
        let before = vec![
            host("10.0.0.1", "00:00:00:00:00:01", &[80]),
            host("10.0.0.2", "00:00:00:00:00:02", &[22]),
            host("10.0.0.3", "00:00:00:00:00:03", &[]),
        ];
        let mut moved = host("10.0.0.9", "00:00:00:00:00:02", &[22, 445]);
        moved.hostname = Some("nas".into());
        let after = vec![
            host("10.0.0.1", "00:00:00:00:00:01", &[80]),
            moved,
            host("10.0.0.4", "00:00:00:00:00:04", &[]),
        ];
        let d = diff(&before, &after);
        assert_eq!(d.joined.len(), 1);
        assert_eq!(d.left.len(), 1);
        assert_eq!(d.unchanged, 1);
        let c = &d.changed[0].changes;
        assert!(c.iter().any(|s| s.contains("10.0.0.2 → 10.0.0.9")));
        assert!(c.iter().any(|s| s == "ports opened 445"));
        assert!(c.iter().any(|s| s.starts_with("name")));
        assert_eq!(d.headline(), "1 joined, 1 left, 1 changed");
        assert_eq!(d.lines().len(), 3);
        assert!(diff(&after, &after).is_empty());
    }
}
