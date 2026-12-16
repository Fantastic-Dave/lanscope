//! Remembered devices: custom names and comments, first/last seen, and "new device"
//! detection across scans.
//!
//! Devices are keyed by MAC address when known (it survives DHCP address changes),
//! otherwise by IP address. The store is a small JSON file in the user's data folder.

use crate::mac::Mac;
use crate::model::Host;
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KnownDevice {
    pub key: String,
    #[serde(default)]
    pub mac: Option<Mac>,
    #[serde(default)]
    pub last_ip: Option<IpAddr>,
    /// Name chosen by the user.
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub comment: Option<String>,
    /// Name the scan found last time (DNS/NetBIOS/mDNS…), for display when offline.
    #[serde(default)]
    pub seen_as: Option<String>,
    #[serde(default)]
    pub vendor: Option<String>,
    pub first_seen: DateTime<Local>,
    pub last_seen: DateTime<Local>,
    #[serde(default)]
    pub times_seen: u32,
}

#[derive(Debug, Default)]
pub struct Inventory {
    path: Option<PathBuf>,
    devices: BTreeMap<String, KnownDevice>,
}

#[derive(Serialize, Deserialize)]
struct FileFormat {
    version: u32,
    devices: Vec<KnownDevice>,
}

/// Stable identity for a host.
pub fn key_for(ip: IpAddr, mac: Option<Mac>) -> String {
    match mac.filter(|m| m.is_valid_unicast()) {
        Some(m) => format!("mac:{m}"),
        None => format!("ip:{ip}"),
    }
}

pub fn host_key(h: &Host) -> String {
    key_for(h.ip, h.mac)
}

impl Inventory {
    /// `$LANSCOPE_DATA_DIR/devices.json`, else e.g. `%APPDATA%\LanScope\devices.json`,
    /// `~/Library/Application Support/LanScope/devices.json`,
    /// `~/.local/share/LanScope/devices.json`.
    pub fn default_path() -> Option<PathBuf> {
        let dir = std::env::var_os("LANSCOPE_DATA_DIR")
            .map(PathBuf::from)
            .or_else(|| dirs::data_dir().map(|d| d.join("LanScope")))?;
        Some(dir.join("devices.json"))
    }

    /// Load from the default location (empty if there is none yet).
    pub fn load_default() -> Self {
        match Self::default_path() {
            Some(p) => Self::load(&p),
            None => Self::default(),
        }
    }

    /// Load from `path`. A missing file gives an empty inventory; an unreadable one is
    /// moved aside to `devices.json.bak` so it is never silently overwritten.
    pub fn load(path: &Path) -> Self {
        let mut inv = Inventory {
            path: Some(path.to_path_buf()),
            devices: BTreeMap::new(),
        };
        let Ok(text) = std::fs::read_to_string(path) else {
            return inv;
        };
        match serde_json::from_str::<FileFormat>(&text) {
            Ok(f) => {
                inv.devices = f.devices.into_iter().map(|d| (d.key.clone(), d)).collect();
            }
            Err(_) => {
                let _ = std::fs::rename(path, path.with_extension("json.bak"));
            }
        }
        inv
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Write atomically (temp file + rename).
    pub fn save(&self) -> io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let file = FileFormat {
            version: 1,
            devices: self.devices.values().cloned().collect(),
        };
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&file)?)?;
        std::fs::rename(&tmp, path)
    }

    pub fn len(&self) -> usize {
        self.devices.len()
    }

    pub fn is_empty(&self) -> bool {
        self.devices.is_empty()
    }

    pub fn devices(&self) -> impl Iterator<Item = &KnownDevice> {
        self.devices.values()
    }

    pub fn get(&self, key: &str) -> Option<&KnownDevice> {
        self.devices.get(key)
    }

    /// Find a device by key, MAC address, last IP address or (case-insensitive) name.
    pub fn find(&self, query: &str) -> Option<&KnownDevice> {
        let q = query.trim();
        if let Some(d) = self.devices.get(q) {
            return Some(d);
        }
        if let Ok(mac) = q.parse::<Mac>() {
            return self.devices.values().find(|d| d.mac == Some(mac));
        }
        if let Ok(ip) = q.parse::<IpAddr>() {
            return self
                .devices
                .values()
                .filter(|d| d.last_ip == Some(ip))
                .max_by_key(|d| d.last_seen);
        }
        self.devices.values().find(|d| {
            d.name.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(q))
                || d.seen_as
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(q))
        })
    }

    /// Copy remembered details onto a scan result and flag devices never seen before.
    /// Call with the inventory as it was *before* this scan is recorded.
    pub fn annotate(&self, h: &mut Host) {
        if !h.alive {
            return;
        }
        match self.devices.get(&host_key(h)) {
            Some(d) => {
                h.alias = d.name.clone();
                h.comment = d.comment.clone();
                h.first_seen = Some(d.first_seen);
                h.is_new = false;
            }
            None => {
                h.is_new = !self.devices.is_empty(); // the very first scan isn't "all new"
                h.first_seen = h.last_seen;
            }
        }
    }

    /// Remember every live host from a scan.
    pub fn record(&mut self, hosts: &[Host]) {
        let now = Local::now();
        for h in hosts.iter().filter(|h| h.alive) {
            let key = host_key(h);
            let seen_as = h.found_name().map(str::to_string);
            let d = self
                .devices
                .entry(key.clone())
                .or_insert_with(|| KnownDevice {
                    key,
                    mac: h.mac,
                    last_ip: Some(h.ip),
                    name: None,
                    comment: None,
                    seen_as: None,
                    vendor: None,
                    first_seen: h.last_seen.unwrap_or(now),
                    last_seen: now,
                    times_seen: 0,
                });
            d.last_ip = Some(h.ip);
            d.last_seen = h.last_seen.unwrap_or(now);
            d.times_seen = d.times_seen.saturating_add(1);
            if seen_as.is_some() {
                d.seen_as = seen_as;
            }
            if h.vendor.is_some() {
                d.vendor = h.vendor.clone();
            }
        }
    }

    /// Set or clear the custom name and comment of the device behind `h`, creating the
    /// entry if needed. Returns the key.
    pub fn set_label(&mut self, h: &Host, name: Option<String>, comment: Option<String>) -> String {
        let clean = |s: Option<String>| s.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let key = host_key(h);
        if !self.devices.contains_key(&key) {
            self.record(std::slice::from_ref(h));
        }
        if let Some(d) = self.devices.get_mut(&key) {
            d.name = clean(name);
            d.comment = clean(comment);
        }
        key
    }

    /// Set the name and comment of a known device by key. Returns false if unknown.
    pub fn update(&mut self, key: &str, name: Option<String>, comment: Option<String>) -> bool {
        let clean = |s: Option<String>| s.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        match self.devices.get_mut(key) {
            Some(d) => {
                d.name = clean(name);
                d.comment = clean(comment);
                true
            }
            None => false,
        }
    }

    /// Rename by key/MAC/IP/name; `None` clears the name.
    pub fn rename(&mut self, query: &str, name: Option<String>) -> Option<String> {
        let key = self.find(query)?.key.clone();
        let d = self.devices.get_mut(&key)?;
        d.name = name.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        Some(key)
    }

    pub fn forget(&mut self, query: &str) -> Option<KnownDevice> {
        let key = self.find(query)?.key.clone();
        self.devices.remove(&key)
    }

    pub fn clear(&mut self) {
        self.devices.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::FoundBy;

    fn host(ip: &str, mac: Option<&str>) -> Host {
        let mut h = Host::new(ip.parse().unwrap());
        h.alive = true;
        h.found_by = Some(FoundBy::Icmp);
        h.last_seen = Some(Local::now());
        if let Some(m) = mac {
            h.set_mac(m.parse().unwrap());
        }
        h
    }

    #[test]
    fn new_device_detection_and_labels() {
        let dir = std::env::temp_dir().join(format!("lanscope-inv-{}", std::process::id()));
        let path = dir.join("devices.json");
        let _ = std::fs::remove_dir_all(&dir);

        let mut inv = Inventory::load(&path);
        let mut a = host("192.168.1.10", Some("00:11:22:33:44:55"));
        inv.annotate(&mut a);
        assert!(
            !a.is_new,
            "first ever scan should not flag everything as new"
        );
        inv.record(&[a.clone()]);
        inv.set_label(&a, Some("  NAS ".into()), Some("loft".into()));
        inv.save().unwrap();

        // Next scan: same MAC on a new IP keeps its label; an unknown MAC is new.
        let inv = Inventory::load(&path);
        let mut moved = host("192.168.1.99", Some("00:11:22:33:44:55"));
        let mut stranger = host("192.168.1.50", Some("00:11:22:aa:bb:cc"));
        inv.annotate(&mut moved);
        inv.annotate(&mut stranger);
        assert_eq!(moved.alias.as_deref(), Some("NAS"));
        assert_eq!(moved.comment.as_deref(), Some("loft"));
        assert_eq!(moved.display_name(), Some("NAS"));
        assert!(!moved.is_new);
        assert!(stranger.is_new);

        assert!(inv.find("nas").is_some());
        assert!(inv.find("00-11-22-33-44-55").is_some());
        assert!(inv.find("192.168.1.10").is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_file_is_kept_aside() {
        let dir = std::env::temp_dir().join(format!("lanscope-inv-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("devices.json");
        std::fs::write(&path, "{ not json").unwrap();
        let inv = Inventory::load(&path);
        assert!(inv.is_empty());
        assert!(dir.join("devices.json.bak").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keys() {
        let h = host("10.0.0.1", None);
        assert_eq!(host_key(&h), "ip:10.0.0.1");
        let h = host("10.0.0.1", Some("aa:bb:cc:00:11:22"));
        assert_eq!(host_key(&h), "mac:AA:BB:CC:00:11:22");
    }
}
