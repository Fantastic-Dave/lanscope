# LanScope

**A fast, free and open-source network scanner, written in Rust.**
Think SoftPerfect Network Scanner or Advanced IP Scanner, but GPL-licensed and cross-platform
(Windows, macOS, Linux), with both a desktop app and a command-line tool.

![LanScope desktop app](docs/screenshot.png)

## Features

| | |
|---|---|
| **Host discovery** | ICMP ping, TCP probes (a refused connection still proves the host is up), and an **ARP cache sweep** that finds firewalled machines that ignore ping. |
| **Host names** | Reverse DNS through the system resolver, plus **NetBIOS** computer name, workgroup/domain and logged-in user (UDP 137). |
| **MAC & vendor** | MAC addresses from the ARP/neighbour table, vendor names from the full embedded **IEEE OUI registry**, and detection of randomised (private) MACs. |
| **Port scanning** | Fast async TCP connect scan of common LAN services, custom lists (`22,80,8000-8100`) or all 65,535 ports. |
| **Service details** | Banner grabbing (SSH, FTP, SMTP…), web page `<title>` and `Server:` header, OS hint from TTL and open services. |
| **Wake-on-LAN** | Send magic packets from the result list or to any MAC. |
| **Open in…** | One click to open a host's web page, SSH, shared folders (SMB), Remote Desktop or VNC. |
| **Export** | CSV, JSON, or a self-contained HTML report. |
| **Ranges** | `192.168.1.0/24`, `10.0.0.1-50`, `10.0.0.1-10.0.3.20`, `192.168.1.*`, host names, or a mix. Your local subnet is detected automatically. |

No telemetry, no accounts, no ads. Nothing leaves your network.

## Install

Pre-built binaries for Windows, macOS and Linux are attached to each
[release](../../releases) (built by `.github/workflows/release.yml` when you push a `v*` tag).
Each archive contains `lanscope-gui` (the desktop app) and `lanscope` (the CLI).

### Build from source

You need Rust 1.95 or newer ([rustup.rs](https://rustup.rs)).

```sh
git clone https://github.com/Fantastic-Dave/lanscope
cd lanscope
cargo build --release
# binaries: target/release/lanscope-gui and target/release/lanscope
```

On Linux the desktop app needs X11 or Wayland. Building on a minimal system may need
`libxkbcommon-dev` and `libgtk-3-dev` (for the native file dialog).

## Desktop app

```sh
cargo run --release -p lanscope-gui
```

* The **Range** box starts out with your local subnet; the **Detected networks** menu lists every interface.
* **Enter** starts a scan, **Esc** stops it. Hosts appear as they answer, then fill in with names, ports and titles.
* Click a column header to sort, type in **Filter** to search across every column.
* **Double-click** a host for full details (banners, user, TTL…). **Right-click** to copy, open, wake or rescan it.
* **⚙ Options** controls timeouts, parallelism and which probes run. Settings are remembered.
* **File → Export** saves CSV, JSON or an HTML report.

## Command line

```sh
lanscope                                   # scan your local subnet with default settings
lanscope scan 192.168.1.0/24               # a specific network
lanscope scan 10.0.0.1-50 nas.local -p 22,80,443,8000-8100
lanscope scan 192.168.1.0/24 --fast        # discovery only: who is online, MAC, vendor
lanscope scan 192.168.1.10 -p all          # every TCP port on one host
lanscope scan 192.168.1.0/24 -o report.html   # also .csv / .json
lanscope scan 192.168.1.0/24 -f json -q | jq '.[] | select(.open_ports | length > 0)'
lanscope interfaces                        # local networks and suggested ranges
lanscope wol 00:11:22:33:44:55             # Wake-on-LAN
```

Run `lanscope scan --help` for every option (timeouts, parallelism, disabling individual probes,
showing hosts that don't respond, and more).

## Ping permissions

ICMP needs a little help on some systems. If it isn't available, LanScope tells you and keeps
going with TCP and ARP discovery, which on a local network finds almost everything anyway.

* **Windows** — works for normal users (uses the same `IcmpSendEcho` API as `ping.exe`).
* **macOS** — works for normal users (unprivileged ICMP sockets).
* **Linux** — works if your distribution allows unprivileged ping (most do). Otherwise do one of:
  ```sh
  sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"   # allow for all users
  sudo setcap cap_net_raw+ep target/release/lanscope       # or grant the binary raw sockets
  ```

## How a scan works

1. **Discovery.** Each address is probed with ICMP and a handful of TCP ports in parallel
   (up to 256 hosts at once, with a cap on open sockets). The first answer wins.
2. **ARP sweep.** Probing makes the OS resolve every local address with ARP. Afterwards LanScope
   reads the neighbour table: anything with a MAC address is up, even if it dropped every packet.
3. **Details.** For each live host, in parallel: reverse DNS, NetBIOS query, TCP port scan,
   then banners and HTTP titles for the open ports.

Results stream to the UI as events, so the table fills in live.

## Project layout

```
crates/
  lanscope-core/   scanning engine (library) — usable from your own Rust code
    targets.rs     range parsing          scanner.rs   discovery + details pipeline
    ports.rs       port lists, TCP scan   neighbors.rs ARP table (Linux/macOS/Windows)
    netbios.rs     NBSTAT queries         probe.rs     banners, HTTP title
    mac.rs         MAC type, OUI vendor   iface.rs     local interfaces, default range
    wol.rs         Wake-on-LAN            export.rs    CSV / JSON / HTML
    winping.rs     Windows ICMP API
  lanscope-cli/    `lanscope` command-line tool (clap, comfy-table, indicatif)
  lanscope-gui/    `lanscope-gui` desktop app (egui / eframe)
```

Using the engine from Rust:

```rust
use lanscope_core::{targets, no_events, CancellationToken, ScanOptions, Scanner};

let ips = targets::parse_targets("192.168.1.0/24")?;
let (hosts, summary) = Scanner::new(ScanOptions::default())
    .scan(ips, no_events(), CancellationToken::new())
    .await;
```

## Development

```sh
cargo test --all          # unit tests: parsers, NetBIOS packets, exports, a live localhost scan
cargo clippy --all-targets
cargo fmt --all
```

CI runs on Windows, macOS and Linux for every push and pull request.

## Roadmap

Ideas that would bring it closer to SoftPerfect's feature set — contributions welcome:

- [ ] SMB share enumeration (list shared folders, not just detect the service)
- [ ] SNMP (sysName, sysDescr) and mDNS / Bonjour / UPnP device names
- [ ] HTTPS titles and certificate details (via `rustls`)
- [ ] IPv6 neighbour discovery
- [ ] Saved host lists, scan history and "new device" highlighting
- [ ] Remote shutdown / WMI queries on Windows
- [ ] Customisable columns and user-defined "open with" tools

## Responsible use

Only scan networks you own or have permission to scan. Port scanning other people's
networks can violate laws and acceptable-use policies.

## License

GNU General Public License v3.0 or later — see [LICENSE](LICENSE).
Vendor names come from the public IEEE OUI registry via the MIT-licensed
[`oui-data`](https://crates.io/crates/oui-data) crate.
