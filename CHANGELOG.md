# Changelog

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
