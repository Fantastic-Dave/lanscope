# LanScope

**A fast, free and open-source network scanner, written in Rust.**
Think SoftPerfect Network Scanner or Advanced IP Scanner, but GPL-licensed and cross-platform
(Windows, macOS, Linux), with both a desktop app and a command-line tool.

![LanScope desktop app](docs/screenshot.png)

## Features

| | |
|---|---|
| **Host discovery** | ICMP ping, TCP probes (a refused connection still proves the host is up), and an **ARP cache sweep** that finds firewalled machines that ignore ping. |
| **Host names** | Reverse DNS, **NetBIOS** computer name, workgroup/domain and logged-in user, and **Bonjour/mDNS** `.local` names for Macs, iPhones, Linux and IoT devices. |
| **Device identification** | **UPnP/SSDP** friendly name, maker and model (smart TVs, media servers, routers, consoles), **WS-Discovery/ONVIF** (IP cameras, Windows PCs, printers) and **SNMP** system name, description, location, contact and uptime (switches, printers, NAS, UPS). Every device gets a **type** — router, camera, printer, NAS, TV, phone, PC… |
| **IPv6** | Each device's IPv6 addresses, found through IPv6 neighbour discovery. |
| **Shared folders** | Lists SMB shares and printers, with one-click opening — Windows `NetShareEnum` with your credentials, `smbutil` on macOS, `smbclient` on Linux. |
| **MAC & vendor** | MAC addresses from the ARP/neighbour table, vendor names from the full embedded **IEEE OUI registry**, and detection of randomised (private) MACs. |
| **Port scanning** | Fast async TCP connect scan of common LAN services, custom lists (`22,80,8000-8100`) or all 65,535 ports. |
| **Service details** | Banner grabbing (SSH, FTP, SMTP…), web page `<title>` and `Server:` header over **HTTP and HTTPS**, TLS certificate name/issuer/expiry, OS hint from TTL and open services. |
| **Device inventory** | Remembers every device by MAC address: give devices your own **names and comments**, see first/last seen, and get **new devices highlighted** after each scan. |
| **Monitoring & alerts** | Repeat the scan every N minutes; get a **desktop notification** or a **webhook** (Slack, Discord, ntfy, Home Assistant…) when devices **join or leave**. `lanscope watch` does the same from a terminal or server. |
| **Latency monitor** | Live chart of round-trip time, **packet loss and jitter** for any host, with a quality verdict; `lanscope ping` on the command line. |
| **Compare scans** | Compare current results with a saved scan, or two saved scans with `lanscope diff`: joined, left, address/name/port/share changes. |
| **Remote control** | Windows: shut down, restart or send a message to a remote PC (with confirmation). |
| **Wake-on-LAN** | Send magic packets from the result list or to any MAC. |
| **Open in…** | One click to open a host's web page, SSH, a shared folder, Remote Desktop or VNC — plus your own **custom tools** (`putty -ssh {ip}`, `ping -t {ip}`…). |
| **Export** | CSV, JSON, TXT, XML, a **SQLite** database, or a self-contained HTML report; JSON results can be opened again later. |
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
* **Double-click** a host for full details (SNMP, UPnP, certificate, shares, banners…) and to give it
  **your own name and comment**. **Right-click** to copy, open a share, run a tool, wake or rescan it.
* Devices that were never seen before get a **NEW** badge. **Tools → Known devices** lists every device
  ever seen, where you can rename, comment or forget them.
* **Scan → Repeat every N min** keeps an eye on the network.
* **View → Columns** chooses what the table shows; **Tools → Custom tools** adds your own programs with
  `{ip}`, `{host}` and `{mac}` placeholders (run directly, never through a shell).
* **⚙ Options** controls timeouts, parallelism, the SNMP community, which probes run, and alerts
  (desktop notifications, webhook URL with a **Test** button). Settings are remembered.
* Right-click → **Monitor latency…** opens a live chart of response time, loss and jitter.
  On Windows, **Remote** → message / shut down / restart (asks for confirmation first).
* **File → Export** saves CSV, JSON, TXT, XML, SQLite or an HTML report; **File → Open results**
  reloads a JSON file and **File → Compare with saved results** shows what changed since then.

## Command line

```sh
lanscope                                   # scan your local subnet with default settings
lanscope scan 192.168.1.0/24               # a specific network
lanscope scan 10.0.0.1-50 nas.local -p 22,80,443,8000-8100
lanscope scan 192.168.1.0/24 --fast        # discovery only: who is online, MAC, vendor
lanscope scan 192.168.1.10 -p all          # every TCP port on one host
lanscope scan 192.168.1.0/24 -o report.html   # also .csv / .json
lanscope scan 192.168.1.0/24 -f json -q | jq '.[] | select(.open_ports | length > 0)'
lanscope scan 192.168.1.0/24 --new         # only devices never seen before
lanscope scan 10.0.0.0/24 --snmp-community monitor
lanscope scan 192.168.1.0/24 -o scan.db    # SQLite database (also .txt, .xml)
lanscope interfaces                        # local networks and suggested ranges

lanscope watch 192.168.1.0/24 --every 5m   # report devices joining/leaving
lanscope watch --every 10m --webhook https://ntfy.sh/my-lan-alerts
lanscope diff monday.json friday.json      # what changed between two saved scans
lanscope ping 192.168.1.1 -c 20            # latency, loss and jitter
lanscope wol 00:11:22:33:44:55             # Wake-on-LAN

lanscope devices                           # everything seen in earlier scans
lanscope devices name 00:11:22:33:44:55 "Living room TV"
lanscope devices comment 192.168.1.20 "Dad's laptop"
lanscope devices forget "Old printer"
```

The device list lives in `%APPDATA%\LanScope\devices.json` (Windows),
`~/Library/Application Support/LanScope/devices.json` (macOS) or
`~/.local/share/LanScope/devices.json` (Linux); `lanscope devices path` prints it and
`LANSCOPE_DATA_DIR` overrides it.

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
3. **IPv6.** A ping to the all-nodes multicast address fills the IPv6 neighbour table; its
   entries are matched to devices by MAC address.
4. **Details.** For each live host, in parallel: reverse DNS, NetBIOS, mDNS, SNMP, UPnP and
   WS-Discovery (from multicast searches sent at the start), the TCP port scan, then banners,
   HTTP/HTTPS titles and SMB shares for the open ports. Finally the device type is worked out
   from everything found.
5. **Inventory.** Results are matched against devices seen before (by MAC address) to add your
   labels and flag newcomers.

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
    mdns.rs        Bonjour names          snmp.rs      SNMP v2c/v1 system group
    upnp.rs        SSDP + device XML      shares.rs    SMB share listing
    inventory.rs   remembered devices     winping.rs   Windows ICMP API
    wsd.rs         WS-Discovery / ONVIF   classify.rs  device type guessing
    diff.rs        scan comparison        monitor.rs   latency / loss / jitter
    notify.rs      webhook alerts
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

- [x] SMB shares, SNMP, mDNS, UPnP, WS-Discovery/ONVIF, HTTPS certificates
- [x] Remembered devices, custom names, new-device highlighting, repeat scans
- [x] Join/leave alerts (desktop + webhook), scan comparison, `watch` mode
- [x] Live latency/loss/jitter monitor, IPv6 addresses, device types
- [x] TXT / XML / SQLite export, remote shutdown and messages (Windows)
- [ ] SNMPv3 and saved credentials
- [ ] WMI / remote registry / SSH / PowerShell queries
- [ ] DHCP server and duplicate-IP detection
- [ ] MAC addresses across routers (via the router's SNMP ARP table)

## Responsible use

Only scan networks you own or have permission to scan. Port scanning other people's
networks can violate laws and acceptable-use policies.

## License

GNU General Public License v3.0 or later — see [LICENSE](LICENSE).
Vendor names come from the public IEEE OUI registry via the MIT-licensed
[`oui-data`](https://crates.io/crates/oui-data) crate.
