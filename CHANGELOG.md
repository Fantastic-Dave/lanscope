# Changelog

## 0.3.0

### New
- **Join/leave alerts**: after each scan of the same range, LanScope reports devices that joined or left — as a **desktop notification** and/or a **webhook** POST (works with Slack, Discord, Mattermost, ntfy, Home Assistant, n8n…). Options has a **Test** button.
- **`lanscope watch`**: re-scan on a schedule (`--every 5m`), print joins/leaves/changes with timestamps, optional `--webhook`, `--count`, and `-o` to keep the latest results.
- **Compare scans**: `lanscope diff old.json new.json` and **File → Compare with saved results** list joined, left and changed devices (new address, name, opened/closed ports, shares, web title).
- **Latency monitor**: right-click → **Monitor latency…** charts round-trip time, packet loss and jitter live with a quality verdict; `lanscope ping HOST` does the same in a terminal (TCP fallback without ping permission).
- **WS-Discovery / ONVIF**: finds IP cameras (name and model), Windows PCs and WSD printers.
- **Device types**: router, switch/AP, printer, camera, NAS, hypervisor, TV/media, console, smart home, phone, Mac, Windows PC or Linux/server, shown with an icon in a new **Type** column and in every export.
- **IPv6 addresses** per device from IPv6 neighbour discovery (new **IPv6** column, hidden by default).
- **Exports**: plain text, XML and a **SQLite** database (`hosts`, `ports`, `shares` tables) in addition to CSV, JSON and HTML.
- **Windows remote actions**: send a message, shut down, restart, or cancel a pending shutdown, with a confirmation dialog.
- Option to include **hidden shares** (C$, ADMIN$…); **Nmap** is added to the default custom tools when it is installed.

### Changed
- The Options window scrolls, and release notes are now taken from this changelog.

## 0.2.0

### New
- **Bonjour / mDNS names** (`.local`) for Macs, iPhones, Linux, printers and IoT devices.
- **SNMP** system name, description, location, contact and uptime (community configurable, `public` by default).
- **UPnP / SSDP** device descriptions: friendly name, manufacturer, model and device type.
- **Shared folders**: lists SMB shares and printers (Windows `NetShareEnum`, macOS `smbutil`, Linux `smbclient`), and opens them in one click.
- **HTTPS**: page titles and certificate subject, issuer, names and expiry on HTTPS ports.
- **Device inventory**: devices are remembered by MAC address. Give them your own names and comments, see first/last seen, and get a **NEW** badge for devices never seen before.
- **CLI**: `lanscope devices` (list / name / comment / forget / path), `--new`, `--snmp-community`, `--no-mdns`, `--no-snmp`, `--no-upnp`, `--no-shares`, `--no-history`.
- **Desktop app**: repeat scans every N minutes, column chooser, custom "open with" tools, Known devices window, label editing in the details window, File → Open results, new Device / Shares / Comment / First seen columns, horizontally scrolling table.
- Exports include the new fields (name, new, comment, mDNS, device, SNMP location, shares, TLS certificate, first seen).

### Changed
- Windows: TCP probes wait 1.5 s by default so "connection refused" answers are seen.

## 0.1.0

First release: ICMP/TCP/ARP discovery, DNS and NetBIOS names, MAC vendors, port scan, banners, HTTP titles, Wake-on-LAN, CSV/JSON/HTML export, desktop app and CLI.
