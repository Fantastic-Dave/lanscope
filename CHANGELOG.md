# Changelog

## 0.5.0

### New
- **Updates**: **Help → Check for updates…** and `lanscope update` find a new version on GitHub, show what's new, and install it in place after verifying it against the release's SHA-256 checksums. **Restart now** opens the new version.
- Update checks are **opt-in**: nothing is sent unless you turn on *Check for updates when LanScope starts* (the app asks once on first start; `lanscope update --auto on` in the CLI). With it on, the app shows a banner for a new version; the CLI mentions it after a command, without slowing it down. Any version can be skipped.
- Built to survive the update source going away: if GitHub is unreachable, rate-limiting or behind a captive portal, startup checks stay quiet and back off (1 hour, doubling up to a week); if the repository is deleted or moved away, startup checks stop after three misses and say so once, and **Update source** (`lanscope update --source owner/repo`) points LanScope at a new home.
- Update checks trust your system's certificates as well as the built-in ones, and honour `HTTPS_PROXY`, so they work behind company proxies.
- Releases now include `SHA256SUMS.txt`.

Versions before 0.5.0 have no updater; download 0.5.0 by hand once.

## 0.4.0

### New
- **Saved credentials** for SSH, Windows and SNMPv3 (`lanscope creds`, **Tools → Credentials**). Passwords are stored in Windows Credential Manager, macOS Keychain or the Linux Secret Service; `LANSCOPE_SECRETS=file` gives headless servers a private file instead.
- **SNMPv3**: authentication with MD5, SHA-1, SHA-224/256/384/512 and privacy with DES or AES-128, with clear errors for unknown users, wrong passphrases or protocols. Choose a v3 credential for scans in Options or with `--snmp-cred`.
- **`lanscope snmp`**: system info, `--get` any OIDs, `--walk` tables, `--arp` to print a device's ARP table.
- **MACs beyond your subnet**: the gateway's ARP table (plus any `--router`) is read over SNMP so hosts on other subnets get MAC addresses and vendors, and hosts only the router sees are found (shown as found via "router").
- **Remote queries**: **SSH** (password or key, trust-on-first-use host keys) reports OS, kernel, uptime, CPU, memory, disks and users, or runs any command; **WMI/CIM** on Windows reports edition, build, model, serial, CPU, memory, disks and the signed-in user. In the details window (**Remote information**) and as `lanscope query`.
- **DHCP server discovery**: `lanscope dhcp` and **Tools → Find DHCP servers** list every server that offers an address (without taking one) and warn when more than one answers — a rogue DHCP server.
- **IP conflict detection**: when the ARP cache, NetBIOS or the router report different MAC addresses for one IP, the host gets an **IP CONFLICT** badge, a warning and an "IP conflict" export column.

### Fixed
- SNMP v1 agents that reject a whole request because of one missing object are now asked object by object.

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
