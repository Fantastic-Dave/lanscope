//! Reading the operating system's ARP / neighbour cache to learn MAC addresses.
//!
//! During discovery every probed address on the local segment makes the OS send an
//! ARP request. Hosts with a firewall that drops ping and TCP still answer ARP, so
//! after the sweep the neighbour cache tells us about devices that would otherwise
//! look offline — the same trick SoftPerfect's scanner uses.

use crate::mac::Mac;
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// Snapshot of the IPv4 neighbour table (IP → MAC). Never fails: an empty map is returned
/// if the table cannot be read.
pub fn arp_table() -> HashMap<Ipv4Addr, Mac> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = std::fs::read_to_string("/proc/net/arp") {
            let t = parse_proc_net_arp(&text);
            if !t.is_empty() {
                return t;
            }
        }
        if let Some(text) = run("ip", &["-4", "neigh", "show"]) {
            return parse_generic(&text);
        }
        HashMap::new()
    }
    #[cfg(windows)]
    {
        run("arp", &["-a"])
            .map(|t| parse_generic(&t))
            .unwrap_or_default()
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        run("arp", &["-an"])
            .map(|t| parse_generic(&t))
            .unwrap_or_default()
    }
}

#[allow(dead_code)]
fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let mut c = std::process::Command::new(cmd);
    c.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        c.creation_flags(CREATE_NO_WINDOW);
    }
    let out = c.output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Linux `/proc/net/arp`. Flags `0x0` means the entry is incomplete (no reply yet).
pub fn parse_proc_net_arp(text: &str) -> HashMap<Ipv4Addr, Mac> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 4 || f[2] == "0x0" {
                return None;
            }
            let ip: Ipv4Addr = f[0].parse().ok()?;
            let mac: Mac = f[3].parse().ok()?;
            mac.is_valid_unicast().then_some((ip, mac))
        })
        .collect()
}

/// Works for Windows `arp -a`, macOS/BSD `arp -an` and Linux `ip neigh`: on each line
/// take the first token that is an IPv4 address and the first later token that is a MAC.
/// This keeps working when Windows prints localised column headers.
pub fn parse_generic(text: &str) -> HashMap<Ipv4Addr, Mac> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let mut tokens = line
            .split_whitespace()
            .map(|t| t.trim_matches(|c| c == '(' || c == ')'));
        let Some(ip) = tokens.by_ref().find_map(|t| t.parse::<Ipv4Addr>().ok()) else {
            continue;
        };
        if line.contains("Interface:") || line.contains("FAILED") || line.contains("INCOMPLETE") {
            continue;
        }
        if let Some(mac) = tokens.find_map(|t| t.parse::<Mac>().ok()) {
            if mac.is_valid_unicast() {
                map.insert(ip, mac);
            }
        }
    }
    map
}

/// Snapshot of the IPv6 neighbour table (address, MAC). Multicast addresses and
/// incomplete entries are skipped.
pub fn ipv6_table() -> Vec<(Ipv6Addr, Mac)> {
    #[cfg(target_os = "linux")]
    let text = run("ip", &["-6", "neigh", "show"]);
    #[cfg(windows)]
    let text = run("netsh", &["interface", "ipv6", "show", "neighbors"]);
    #[cfg(all(unix, not(target_os = "linux")))]
    let text = run("ndp", &["-an"]);
    text.map(|t| parse_ipv6(&t)).unwrap_or_default()
}

fn parse_v6_token(t: &str) -> Option<Ipv6Addr> {
    let t = t.trim_matches(|c| c == '(' || c == ')');
    let t = t.split('%').next()?;
    t.parse().ok()
}

/// Works for Linux `ip -6 neigh`, macOS/BSD `ndp -an` and Windows
/// `netsh interface ipv6 show neighbors`.
pub fn parse_ipv6(text: &str) -> Vec<(Ipv6Addr, Mac)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if ["failed", "incomplete", "unreachable"]
            .iter()
            .any(|w| lower.contains(w))
        {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let Some(ip) = tokens.by_ref().find_map(parse_v6_token) else {
            continue;
        };
        if ip.is_multicast() || ip.is_unspecified() || ip.is_loopback() {
            continue;
        }
        if let Some(mac) = tokens.find_map(|t| t.parse::<Mac>().ok()) {
            if mac.is_valid_unicast() && !out.contains(&(ip, mac)) {
                out.push((ip, mac));
            }
        }
    }
    out
}

/// Ping the all-nodes multicast address on each interface so IPv6 neighbours answer
/// and land in the neighbour table. `interfaces` are (name, index) pairs.
pub async fn wake_ipv6(interfaces: &[(String, u32)], wait: Duration) {
    let runs = interfaces.iter().map(|(name, index)| {
        let mut cmd;
        #[cfg(windows)]
        {
            let _ = name;
            cmd = tokio::process::Command::new("ping");
            cmd.args(["-n", "2", "-w", "1000", &format!("ff02::1%{index}")]);
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        #[cfg(target_os = "linux")]
        {
            let _ = index;
            cmd = tokio::process::Command::new("ping");
            cmd.args([
                "-6",
                "-c",
                "2",
                "-i",
                "0.5",
                "-w",
                "2",
                &format!("ff02::1%{name}"),
            ]);
        }
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            let _ = index;
            cmd = tokio::process::Command::new("ping6");
            cmd.args(["-c", "2", &format!("ff02::1%{name}")]);
        }
        cmd.kill_on_drop(true)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        async move {
            if let Ok(child) = cmd.spawn() {
                let _ = tokio::time::timeout(wait, child.wait_with_output()).await;
            }
        }
    });
    futures::future::join_all(runs).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_net_arp() {
        let t = "IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         a4:2b:b0:11:22:33     *        wlan0
192.168.1.77     0x1         0x0         00:00:00:00:00:00     *        wlan0
192.168.1.20     0x1         0x2         3c:22:fb:aa:bb:cc     *        wlan0
";
        let m = parse_proc_net_arp(t);
        assert_eq!(m.len(), 2);
        assert_eq!(
            m[&"192.168.1.20".parse().unwrap()].to_string(),
            "3C:22:FB:AA:BB:CC"
        );
    }

    #[test]
    fn windows_arp() {
        let t = "
Interface: 192.168.1.10 --- 0x5
  Internet Address      Physical Address      Type
  192.168.1.1           a4-2b-b0-11-22-33     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
";
        let m = parse_generic(t);
        assert_eq!(m.len(), 1);
        assert!(m.contains_key(&"192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn macos_arp() {
        let t = "? (192.168.1.1) at a4:2b:b0:11:22:33 on en0 ifscope [ethernet]
? (192.168.1.5) at (incomplete) on en0 ifscope [ethernet]
? (192.168.1.9) at 0:c:29:1:2:3 on en0 ifscope [ethernet]";
        let m = parse_generic(t);
        assert_eq!(m.len(), 2);
        assert_eq!(
            m[&"192.168.1.9".parse().unwrap()].to_string(),
            "00:0C:29:01:02:03"
        );
    }

    #[test]
    fn ipv6_tables() {
        let linux = "fe80::a62b:b0ff:fe11:2233 dev wlan0 lladdr a4:2b:b0:11:22:33 router STALE
2a02:8010::20 dev wlan0 lladdr 3c:22:fb:aa:bb:cc REACHABLE
fe80::9 dev wlan0 FAILED
ff02::1 dev wlan0 lladdr 33:33:00:00:00:01 NOARP";
        let v = parse_ipv6(linux);
        assert_eq!(v.len(), 2);
        assert_eq!(v[1].0, "2a02:8010::20".parse::<Ipv6Addr>().unwrap());

        let macos =
            "Neighbor                        Linklayer Address  Netif Expire    St Flgs Prbs
fe80::1%en0                     a4:2b:b0:11:22:33     en0 23h59m58s S  R
fe80::18c3:1fff:fe00:1%en0      (incomplete)          en0 expired   N
2a02:8010::30                   3c:22:fb:aa:bb:cc     en0 permanent R";
        assert_eq!(parse_ipv6(macos).len(), 2);

        let windows = "
Interface 12: Wi-Fi

Internet Address                              Physical Address   Type
--------------------------------------------  -----------------  -----------
fe80::a62b:b0ff:fe11:2233                     a4-2b-b0-11-22-33  Reachable (Router)
fe80::5                                       00-00-00-00-00-00  Unreachable
ff02::2                                       33-33-00-00-00-02  Permanent";
        let w = parse_ipv6(windows);
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].1.to_string(), "A4:2B:B0:11:22:33");
    }

    #[test]
    fn ip_neigh() {
        let t = "192.168.1.1 dev wlan0 lladdr a4:2b:b0:11:22:33 REACHABLE
192.168.1.8 dev wlan0  FAILED
192.168.1.9 dev wlan0 lladdr 00:0c:29:01:02:03 STALE";
        assert_eq!(parse_generic(t).len(), 2);
    }
}
