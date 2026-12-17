//! Guessing what kind of device a host is from everything the scan learned:
//! vendor, open ports, UPnP/WS-Discovery/SNMP descriptions, names and web pages.

use crate::model::Host;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Router,
    NetworkGear,
    Printer,
    Camera,
    Nas,
    Hypervisor,
    Media,
    Console,
    SmartHome,
    Phone,
    Mac,
    WindowsPc,
    Server,
}

impl DeviceKind {
    pub fn label(self) -> &'static str {
        match self {
            DeviceKind::Router => "Router",
            DeviceKind::NetworkGear => "Switch / access point",
            DeviceKind::Printer => "Printer",
            DeviceKind::Camera => "Camera",
            DeviceKind::Nas => "NAS",
            DeviceKind::Hypervisor => "Hypervisor",
            DeviceKind::Media => "TV / media",
            DeviceKind::Console => "Game console",
            DeviceKind::SmartHome => "Smart home",
            DeviceKind::Phone => "Phone / tablet",
            DeviceKind::Mac => "Mac",
            DeviceKind::WindowsPc => "Windows PC",
            DeviceKind::Server => "Linux / server",
        }
    }

    pub fn icon(self) -> &'static str {
        match self {
            DeviceKind::Router => "🌐",
            DeviceKind::NetworkGear => "📡",
            DeviceKind::Printer => "🖨",
            DeviceKind::Camera => "📷",
            DeviceKind::Nas => "🗄",
            DeviceKind::Hypervisor => "☁",
            DeviceKind::Media => "📺",
            DeviceKind::Console => "🎮",
            DeviceKind::SmartHome => "💡",
            DeviceKind::Phone => "📱",
            DeviceKind::Mac => "💻",
            DeviceKind::WindowsPc => "🖥",
            DeviceKind::Server => "🐧",
        }
    }
}

impl fmt::Display for DeviceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

fn any(text: &str, words: &[&str]) -> bool {
    words.iter().any(|w| text.contains(w))
}

/// Lower-case bag of every descriptive string we have about the host.
fn signals(h: &Host) -> String {
    let mut parts: Vec<String> = vec![
        h.vendor.clone().unwrap_or_default(),
        h.hostname.clone().unwrap_or_default(),
        h.netbios_name.clone().unwrap_or_default(),
        h.mdns_name.clone().unwrap_or_default(),
        h.http_title.clone().unwrap_or_default(),
        h.http_server.clone().unwrap_or_default(),
        h.tls
            .as_ref()
            .and_then(|t| t.subject.clone())
            .unwrap_or_default(),
    ];
    if let Some(u) = &h.upnp {
        parts.extend(
            [&u.friendly_name, &u.manufacturer, &u.model, &u.device_type]
                .into_iter()
                .flatten()
                .cloned(),
        );
    }
    if let Some(s) = &h.snmp {
        parts.extend([&s.name, &s.description].into_iter().flatten().cloned());
    }
    if let Some(w) = &h.wsd {
        parts.extend(w.types.iter().cloned());
        parts.extend([&w.name, &w.hardware].into_iter().flatten().cloned());
    }
    parts.join(" | ").to_lowercase()
}

pub fn classify(h: &Host) -> Option<DeviceKind> {
    let t = signals(h);
    let port = |p: u16| h.has_port(p);
    let upnp_type = h
        .upnp
        .as_ref()
        .and_then(|u| u.device_type.clone())
        .unwrap_or_default();

    if h.is_gateway || upnp_type.contains("InternetGatewayDevice") || upnp_type == "WANDevice" {
        return Some(DeviceKind::Router);
    }
    if h.wsd.as_ref().is_some_and(|w| w.is_camera())
        || any(
            &t,
            &[
                "hikvision",
                "dahua",
                "axis comm",
                "reolink",
                "amcrest",
                "hanwha",
                "uniview",
                "foscam",
                "vivotek",
                "ip camera",
                "network camera",
                "nvr",
                "ipcam",
            ],
        )
    {
        return Some(DeviceKind::Camera);
    }
    if port(9100)
        || port(631)
        || port(515)
        || h.wsd.as_ref().is_some_and(|w| w.is_printer())
        || any(
            &t,
            &[
                "printer",
                "laserjet",
                "deskjet",
                "officejet",
                "envy",
                "epson",
                "brother ind",
                "kyocera",
                "xerox",
                "ricoh",
                "lexmark",
                "konica",
                "imageclass",
                "imagerunner",
            ],
        )
    {
        return Some(DeviceKind::Printer);
    }
    if port(8006)
        || any(
            &t,
            &["proxmox", "esxi", "vmware esx", "xcp-ng", "xenserver"],
        )
    {
        return Some(DeviceKind::Hypervisor);
    }
    if any(
        &t,
        &[
            "synology",
            "diskstation",
            "qnap",
            "truenas",
            "freenas",
            "unraid",
            "asustor",
            "terramaster",
            "readynas",
            "my cloud",
            "openmediavault",
        ],
    ) {
        return Some(DeviceKind::Nas);
    }
    if any(
        &t,
        &[
            "switch",
            "access point",
            "unifi",
            "ubiquiti",
            "mikrotik",
            "routeros",
            "aruba",
            "ruckus",
            "juniper",
            "omada",
            "procurve",
            "catalyst",
            "netgear gs",
        ],
    ) {
        return Some(DeviceKind::NetworkGear);
    }
    if any(&t, &["nintendo", "playstation", "sony interactive", "xbox"]) {
        return Some(DeviceKind::Console);
    }
    if upnp_type == "MediaRenderer"
        || port(8008)
        || port(8009)
        || any(
            &t,
            &[
                "roku",
                "chromecast",
                "apple tv",
                "appletv",
                "sonos",
                "bravia",
                "webos",
                "tizen",
                "[tv]",
                "smart tv",
                "fire tv",
                "vizio",
                "hisense",
                "tcl ",
                "shield",
            ],
        )
    {
        return Some(DeviceKind::Media);
    }
    if any(
        &t,
        &[
            "espressif",
            "tuya",
            "shelly",
            "itead",
            "sonoff",
            "signify",
            "philips lighting",
            "philips hue",
            "nest labs",
            "ecobee",
            "lifx",
            "tasmota",
            "wiz connected",
            "ring ",
            "home assistant",
            "esphome",
            "meross",
            "wemo",
        ],
    ) {
        return Some(DeviceKind::SmartHome);
    }
    if port(62078)
        || any(
            &t,
            &[
                "iphone", "ipad", "android", "galaxy", "pixel", "oneplus", "redmi", "xiaomi",
            ],
        )
    {
        return Some(DeviceKind::Phone);
    }
    if port(548)
        || any(
            &t,
            &[
                "macbook",
                "imac",
                "mac-mini",
                "mac mini",
                "mac-pro",
                "mac studio",
            ],
        )
    {
        return Some(DeviceKind::Mac);
    }
    if h.wsd.as_ref().is_some_and(|w| w.is_computer())
        || port(3389)
        || (port(135) && port(445))
        || h.os_hint.as_deref() == Some("Windows")
    {
        return Some(DeviceKind::WindowsPc);
    }
    if port(22)
        && (h.os_hint.as_deref() == Some("Linux/Unix/macOS")
            || any(&t, &["raspberry", "ubuntu", "debian", "nginx", "apache"]))
    {
        return Some(DeviceKind::Server);
    }
    if any(&t, &["raspberry pi"]) {
        return Some(DeviceKind::Server);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::OpenPort;
    use crate::upnp::UpnpInfo;
    use crate::wsd::WsdInfo;

    fn host(ports: &[u16]) -> Host {
        let mut h = Host::new("192.168.1.9".parse().unwrap());
        h.alive = true;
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
    fn classifies() {
        let mut gw = host(&[53, 80]);
        gw.is_gateway = true;
        assert_eq!(classify(&gw), Some(DeviceKind::Router));

        assert_eq!(classify(&host(&[80, 9100])), Some(DeviceKind::Printer));
        assert_eq!(classify(&host(&[135, 445])), Some(DeviceKind::WindowsPc));
        assert_eq!(classify(&host(&[62078])), Some(DeviceKind::Phone));
        assert_eq!(classify(&host(&[443, 8006])), Some(DeviceKind::Hypervisor));

        let mut tv = host(&[]);
        tv.upnp = Some(UpnpInfo {
            device_type: Some("MediaRenderer".into()),
            ..Default::default()
        });
        assert_eq!(classify(&tv), Some(DeviceKind::Media));

        let mut cam = host(&[80, 554]);
        cam.wsd = Some(WsdInfo {
            types: vec!["NetworkVideoTransmitter".into()],
            ..Default::default()
        });
        assert_eq!(classify(&cam), Some(DeviceKind::Camera));

        let mut nas = host(&[5000, 445]);
        nas.http_title = Some("Synology DiskStation".into());
        assert_eq!(classify(&nas), Some(DeviceKind::Nas));

        let mut plug = host(&[80]);
        plug.vendor = Some("Espressif Inc.".into());
        assert_eq!(classify(&plug), Some(DeviceKind::SmartHome));

        let mut linux = host(&[22]);
        linux.os_hint = Some("Linux/Unix/macOS".into());
        assert_eq!(classify(&linux), Some(DeviceKind::Server));

        assert_eq!(classify(&host(&[])), None);
    }
}
