//! MAC address type and vendor (OUI) lookup.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

/// A 48-bit IEEE MAC address.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    pub const ZERO: Mac = Mac([0; 6]);
    pub const BROADCAST: Mac = Mac([0xff; 6]);

    pub fn is_zero(&self) -> bool {
        *self == Self::ZERO
    }

    pub fn is_broadcast(&self) -> bool {
        *self == Self::BROADCAST
    }

    pub fn is_multicast(&self) -> bool {
        self.0[0] & 0x01 != 0
    }

    /// Locally administered addresses are usually randomised ("private") MACs
    /// used by phones and laptops, or virtual NICs.
    pub fn is_locally_administered(&self) -> bool {
        self.0[0] & 0x02 != 0
    }

    /// True for a real unicast hardware address.
    pub fn is_valid_unicast(&self) -> bool {
        !self.is_zero() && !self.is_broadcast() && !self.is_multicast()
    }

    /// Vendor name from the embedded IEEE OUI registry.
    pub fn vendor(&self) -> Option<String> {
        if !self.is_valid_unicast() {
            return None;
        }
        if self.is_locally_administered() {
            return Some("(randomised / locally administered)".to_string());
        }
        let hex: String = self.0.iter().map(|b| format!("{b:02X}")).collect();
        oui_data::lookup(&hex).map(|r| r.organization().trim().to_string())
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[derive(Debug, thiserror::Error)]
#[error("invalid MAC address: {0}")]
pub struct MacParseError(String);

impl FromStr for Mac {
    type Err = MacParseError;

    /// Accepts `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff`, `aabb.ccdd.eeff`,
    /// `aabbccddeeff`, and the short `a:b:c:d:e:f` form used by macOS `arp`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let err = || MacParseError(s.to_string());
        let parts: Vec<&str> = s.split([':', '-']).collect();
        let mut out = [0u8; 6];
        if parts.len() == 6 {
            for (i, p) in parts.iter().enumerate() {
                if p.is_empty() || p.len() > 2 {
                    return Err(err());
                }
                out[i] = u8::from_str_radix(p, 16).map_err(|_| err())?;
            }
            return Ok(Mac(out));
        }
        let hex: String = s.chars().filter(|c| *c != '.').collect();
        if hex.len() == 12 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
            for (i, chunk) in out.iter_mut().enumerate() {
                *chunk = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| err())?;
            }
            return Ok(Mac(out));
        }
        Err(err())
    }
}

impl Serialize for Mac {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Mac {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_formats() {
        let want = Mac([0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]);
        for s in [
            "00:1a:2b:3c:4d:5e",
            "00-1A-2B-3C-4D-5E",
            "001a.2b3c.4d5e",
            "001A2B3C4D5E",
            "0:1a:2b:3c:4d:5e",
        ] {
            assert_eq!(s.parse::<Mac>().unwrap(), want, "{s}");
        }
        assert!("00:11:22".parse::<Mac>().is_err());
        assert!("zz:11:22:33:44:55".parse::<Mac>().is_err());
    }

    #[test]
    fn display_roundtrip() {
        let m: Mac = "aa:bb:cc:dd:ee:ff".parse().unwrap();
        assert_eq!(m.to_string(), "AA:BB:CC:DD:EE:FF");
    }

    #[test]
    fn vendor_lookup() {
        // 00:00:0C is Cisco's original OUI.
        let m: Mac = "00:00:0c:12:34:56".parse().unwrap();
        assert!(m.vendor().unwrap().to_lowercase().contains("cisco"));
        let random: Mac = "da:11:22:33:44:55".parse().unwrap();
        assert!(random.vendor().unwrap().contains("randomised"));
    }
}
