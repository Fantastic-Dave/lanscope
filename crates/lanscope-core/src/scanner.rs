//! The scan engine: discovery sweep, ARP sweep, then per-host details.

use crate::iface;
use crate::mac::Mac;
use crate::model::{os_from_ttl, FoundBy, Host, OpenPort, Summary};
use crate::neighbors;
use crate::netbios;
use crate::ports::{self, service_name, tcp_connect, TcpState};
use crate::probe;
use crate::{classify, mdns, shares, snmp, upnp, wsd};
use chrono::Local;
use futures::stream::{self, FuturesUnordered, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use surge_ping::{Client, Config, IcmpPacket, PingIdentifier, PingSequence, ICMP};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

/// Everything that controls a scan. `Default` gives sensible LAN settings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ScanOptions {
    /// Send ICMP echo requests (needs raw-socket or unprivileged-ping permission).
    pub icmp: bool,
    /// Treat any TCP answer (open or refused) on the discovery ports as "alive".
    pub tcp_discovery: bool,
    /// After the sweep, mark hosts found in the ARP cache as alive.
    pub arp_discovery: bool,
    pub discovery_ports: Vec<u16>,
    pub ping_timeout_ms: u64,
    pub ping_attempts: u8,
    pub connect_timeout_ms: u64,
    pub resolve_hostnames: bool,
    pub netbios: bool,
    /// Ports to check on every live host (empty = no port scan).
    pub ports: Vec<u16>,
    pub banners: bool,
    /// Web page titles over HTTP and HTTPS (plus the HTTPS certificate).
    pub http_titles: bool,
    /// Multicast DNS (Bonjour/Avahi) names.
    pub mdns: bool,
    /// SNMP system information (name, description, location, uptime).
    pub snmp: bool,
    pub snmp_community: String,
    /// Saved SNMPv3 credential to use instead of the community (name in the credential
    /// store). Resolve it into `snmp_v3` before scanning.
    pub snmp_credential: Option<String>,
    /// SNMPv3 security resolved from `snmp_credential` (never saved to settings).
    #[serde(skip)]
    pub snmp_v3: Option<snmp::Security>,
    /// Read the gateway's (and `routers`') ARP table over SNMP so hosts on other subnets
    /// get MAC addresses, and address conflicts show up.
    pub router_arp: bool,
    /// Extra routers/switches whose ARP tables to read.
    pub routers: Vec<IpAddr>,
    /// UPnP/SSDP device descriptions (friendly name, maker, model).
    pub upnp: bool,
    /// List SMB shared folders on hosts with port 445/139 open.
    pub shares: bool,
    /// Include hidden administrative shares (C$, ADMIN$…).
    pub hidden_shares: bool,
    /// WS-Discovery (ONVIF cameras, Windows PCs, WSD printers).
    pub wsd: bool,
    /// Find each device's IPv6 addresses through IPv6 neighbour discovery.
    pub ipv6: bool,
    /// Hosts probed at the same time during discovery.
    pub parallel_hosts: usize,
    /// Upper bound on simultaneous TCP connections (keep below the OS file limit).
    pub max_sockets: usize,
    /// Also report addresses that did not answer.
    pub report_dead: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            icmp: true,
            tcp_discovery: true,
            arp_discovery: true,
            discovery_ports: ports::DISCOVERY_PORTS.to_vec(),
            ping_timeout_ms: 1000,
            ping_attempts: 2,
            // Windows retries a SYN after a RST for about a second before it reports
            // "connection refused", so it needs a longer wait to see closed ports.
            connect_timeout_ms: if cfg!(windows) { 1500 } else { 800 },
            resolve_hostnames: true,
            netbios: true,
            ports: ports::DEFAULT_PORTS.to_vec(),
            banners: true,
            http_titles: true,
            mdns: true,
            snmp: true,
            snmp_community: "public".into(),
            snmp_credential: None,
            snmp_v3: None,
            router_arp: true,
            routers: Vec::new(),
            upnp: true,
            shares: true,
            hidden_shares: false,
            wsd: true,
            ipv6: true,
            parallel_hosts: 256,
            max_sockets: if cfg!(target_os = "macos") { 160 } else { 400 },
            report_dead: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Discovery,
    Details,
}

#[derive(Debug, Clone)]
pub enum ScanEvent {
    Started {
        total: usize,
    },
    Progress {
        phase: Phase,
        done: usize,
        total: usize,
    },
    /// A new or updated host. Consumers should upsert by `ip`.
    Host(Box<Host>),
    Warning(String),
    Finished(Summary),
}

pub type EventSink = Arc<dyn Fn(ScanEvent) + Send + Sync>;

/// A sink that drops every event, for callers that only want the final result.
pub fn no_events() -> EventSink {
    Arc::new(|_| {})
}

struct DetailCtx {
    ssdp: HashMap<IpAddr, Vec<String>>,
    wsd: HashMap<IpAddr, wsd::WsdInfo>,
    shares_ok: bool,
    warned_shares: std::sync::atomic::AtomicBool,
    sink: EventSink,
}

pub struct Scanner {
    opts: ScanOptions,
    sockets: Arc<Semaphore>,
}

struct Ctx {
    icmp4: Option<Client>,
    /// Windows: ping IPv4 through IcmpSendEcho (works without admin rights).
    #[cfg_attr(not(windows), allow(dead_code))]
    win_icmp: bool,
    icmp6: Option<Client>,
    own: HashMap<IpAddr, Option<Mac>>,
    ident: u16,
}

impl Scanner {
    pub fn new(opts: ScanOptions) -> Self {
        let sockets = Arc::new(Semaphore::new(opts.max_sockets.max(1)));
        Scanner { opts, sockets }
    }

    pub fn options(&self) -> &ScanOptions {
        &self.opts
    }

    /// Scan `targets`, streaming progress to `sink`. Returns hosts sorted by address.
    pub async fn scan(
        &self,
        targets: Vec<IpAddr>,
        sink: EventSink,
        cancel: CancellationToken,
    ) -> (Vec<Host>, Summary) {
        let started = Instant::now();
        let total = targets.len();
        sink(ScanEvent::Started { total });

        let ctx = Ctx {
            icmp4: if cfg!(windows) {
                None
            } else {
                self.make_icmp(ICMP::V4, &targets, &sink)
            },
            win_icmp: cfg!(windows) && self.opts.icmp,
            icmp6: self.make_icmp(ICMP::V6, &targets, &sink),
            own: iface::own_addresses().into_iter().collect(),
            ident: (std::process::id() as u16).wrapping_mul(31).wrapping_add(7),
        };
        // SSDP replies take a couple of seconds; listen while discovery runs.
        let ssdp = self
            .opts
            .upnp
            .then(|| tokio::spawn(upnp::discover(Duration::from_millis(2500))));
        let wsd_task = self
            .opts
            .wsd
            .then(|| tokio::spawn(wsd::discover(Duration::from_millis(2500))));
        let local_nets = iface::local_networks();
        let v6_task = self.opts.ipv6.then(|| {
            let ifaces: Vec<(String, u32)> = local_nets
                .iter()
                .map(|n| (n.interface.clone(), n.index))
                .collect();
            tokio::spawn(async move {
                neighbors::wake_ipv6(&ifaces, Duration::from_secs(3)).await;
            })
        });
        let gateways: HashSet<IpAddr> = iface::local_networks()
            .iter()
            .filter_map(|n| n.gateway.map(IpAddr::V4))
            .collect();

        // ── Phase 1: discovery ────────────────────────────────────────────────
        let done = AtomicUsize::new(0);
        let mut hosts: Vec<Host> = stream::iter(targets)
            .map(|ip| self.discover(ip, &ctx))
            .buffer_unordered(self.opts.parallel_hosts.max(1))
            .take_until(cancel.cancelled())
            .map(|mut h| {
                let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                h.is_gateway = gateways.contains(&h.ip);
                if h.alive || self.opts.report_dead {
                    sink(ScanEvent::Host(Box::new(h.clone())));
                }
                if n.is_multiple_of(4) || n == total {
                    sink(ScanEvent::Progress {
                        phase: Phase::Discovery,
                        done: n,
                        total,
                    });
                }
                h
            })
            .collect()
            .await;

        // ── Phase 1b: ARP cache ──────────────────────────────────────────────
        if !cancel.is_cancelled() && self.opts.arp_discovery {
            // Give late ARP replies a moment to land in the cache.
            tokio::time::sleep(Duration::from_millis(300)).await;
            let table = neighbors::arp_table();
            for h in hosts.iter_mut() {
                let IpAddr::V4(v4) = h.ip else { continue };
                if let Some(mac) = table.get(&v4) {
                    let was_alive = h.alive;
                    h.set_mac(*mac);
                    if !was_alive {
                        h.alive = true;
                        h.found_by = Some(FoundBy::Arp);
                        h.last_seen = Some(Local::now());
                    }
                    sink(ScanEvent::Host(Box::new(h.clone())));
                }
            }
        }

        // ── Phase 1b': routers' ARP tables over SNMP ─────────────────────────
        let needs_router = hosts.iter().any(|h| h.mac.is_none());
        if !cancel.is_cancelled() && self.opts.router_arp && self.opts.snmp && needs_router {
            let sec = self
                .opts
                .snmp_v3
                .clone()
                .unwrap_or_else(|| snmp::Security::V2c(self.opts.snmp_community.clone()));
            let mut routers: Vec<IpAddr> = self.opts.routers.clone();
            routers.extend(gateways.iter().copied());
            routers.sort();
            routers.dedup();
            let tables = futures::future::join_all(
                routers
                    .iter()
                    .map(|r| snmp::arp_table(*r, &sec, Duration::from_millis(1500))),
            )
            .await;
            let mut table: HashMap<std::net::Ipv4Addr, Vec<Mac>> = HashMap::new();
            for (ip, mac) in tables.into_iter().flatten().flatten() {
                let e = table.entry(ip).or_default();
                if !e.contains(&mac) {
                    e.push(mac);
                }
            }
            for h in hosts.iter_mut() {
                let IpAddr::V4(v4) = h.ip else { continue };
                let Some(macs) = table.get(&v4) else { continue };
                for m in macs {
                    h.note_mac_claim(*m);
                }
                if !h.alive {
                    h.alive = true;
                    h.found_by = Some(FoundBy::Router);
                    h.last_seen = Some(Local::now());
                }
                sink(ScanEvent::Host(Box::new(h.clone())));
            }
        }

        // ── Phase 1c: IPv6 addresses by MAC ──────────────────────────────────
        if let Some(task) = v6_task.filter(|_| !cancel.is_cancelled()) {
            tokio::select! {
                _ = task => {}
                _ = cancel.cancelled() => {}
            }
            // Reading the table runs an external command (slow on Windows): keep it off
            // the async worker threads.
            let table = tokio::task::spawn_blocking(neighbors::ipv6_table)
                .await
                .unwrap_or_default();
            let mut by_mac: HashMap<Mac, Vec<std::net::Ipv6Addr>> = HashMap::new();
            for (ip, mac) in table {
                by_mac.entry(mac).or_default().push(ip);
            }
            for n in &local_nets {
                if let Some(mac) = n.mac {
                    by_mac
                        .entry(mac)
                        .or_default()
                        .extend(n.ipv6.iter().copied());
                }
            }
            for h in hosts.iter_mut().filter(|h| h.alive) {
                if let Some(list) = h.mac.and_then(|m| by_mac.get(&m)) {
                    let mut v = list.clone();
                    // Global addresses first, then link-local.
                    v.sort_by_key(|a| ((a.segments()[0] & 0xffc0) == 0xfe80, *a));
                    v.dedup();
                    h.ipv6 = v;
                }
            }
        }

        // ── Phase 2: details for live hosts ──────────────────────────────────
        let (alive, dead): (Vec<Host>, Vec<Host>) = hosts.into_iter().partition(|h| h.alive);
        let live_total = alive.len();
        let done = AtomicUsize::new(0);
        let detail_parallel = (self.opts.parallel_hosts / 4).clamp(1, 64);
        let ssdp_found = match ssdp {
            Some(task) => tokio::select! {
                r = task => r.unwrap_or_default(),
                _ = cancel.cancelled() => HashMap::new(),
            },
            None => HashMap::new(),
        };
        let wsd_found = match wsd_task {
            Some(task) => tokio::select! {
                r = task => r.unwrap_or_default(),
                _ = cancel.cancelled() => HashMap::new(),
            },
            None => HashMap::new(),
        };
        let shares_ok = self.opts.shares && shares::available();
        let dctx = DetailCtx {
            ssdp: ssdp_found,
            wsd: wsd_found,
            shares_ok,
            warned_shares: std::sync::atomic::AtomicBool::new(false),
            sink: sink.clone(),
        };
        let mut detailed: Vec<Host> = stream::iter(alive)
            .map(|h| self.details(h, &dctx))
            .buffer_unordered(detail_parallel)
            .take_until(cancel.cancelled())
            .map(|h| {
                let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                sink(ScanEvent::Host(Box::new(h.clone())));
                sink(ScanEvent::Progress {
                    phase: Phase::Details,
                    done: n,
                    total: live_total,
                });
                h
            })
            .collect()
            .await;

        if self.opts.report_dead {
            detailed.extend(dead);
        }
        detailed.sort_by_key(|h| h.ip);

        let summary = Summary {
            scanned: total,
            alive: detailed.iter().filter(|h| h.alive).count(),
            open_ports: detailed.iter().map(|h| h.open_ports.len()).sum(),
            elapsed_ms: started.elapsed().as_millis(),
            cancelled: cancel.is_cancelled(),
        };
        sink(ScanEvent::Finished(summary.clone()));
        (detailed, summary)
    }

    fn make_icmp(&self, kind: ICMP, targets: &[IpAddr], sink: &EventSink) -> Option<Client> {
        if !self.opts.icmp {
            return None;
        }
        let needed = targets.iter().any(|ip| match kind {
            ICMP::V4 => ip.is_ipv4(),
            ICMP::V6 => ip.is_ipv6(),
        });
        if !needed {
            return None;
        }
        match Client::new(&Config::builder().kind(kind).build()) {
            Ok(c) => Some(c),
            Err(e) => {
                let why = if e.kind() == std::io::ErrorKind::PermissionDenied {
                    "permission denied".to_string()
                } else {
                    e.to_string().lines().next().unwrap_or_default().to_string()
                };
                sink(ScanEvent::Warning(format!(
                    "ICMP ping unavailable ({why}); using TCP and ARP discovery instead. \
                     To enable ping, run as root/administrator, or on Linux run \
                     `sudo sysctl -w net.ipv4.ping_group_range=\"0 2147483647\"`."
                )));
                None
            }
        }
    }

    async fn discover(&self, ip: IpAddr, ctx: &Ctx) -> Host {
        let mut h = Host::new(ip);
        if let Some(mac) = ctx.own.get(&ip) {
            h.alive = true;
            h.is_self = true;
            h.found_by = Some(FoundBy::Local);
            h.rtt_ms = Some(0.0);
            if let Some(m) = mac {
                h.set_mac(*m);
            }
            h.hostname = local_hostname();
            h.last_seen = Some(Local::now());
            return h;
        }

        let icmp = self.icmp_probe(ip, ctx);
        let tcp = self.tcp_probe(ip);
        tokio::pin!(icmp, tcp);
        let (mut icmp_done, mut tcp_done) = (false, false);
        let result = loop {
            tokio::select! {
                r = &mut icmp, if !icmp_done => {
                    icmp_done = true;
                    if let Some((rtt, ttl)) = r { break Some((FoundBy::Icmp, rtt, ttl)); }
                }
                r = &mut tcp, if !tcp_done => {
                    tcp_done = true;
                    if let Some(rtt) = r {
                        // Give ping a brief moment too: its TTL gives us an OS hint.
                        if !icmp_done {
                            let grace = Duration::from_millis(self.opts.ping_timeout_ms.min(150));
                            if let Ok(Some((irtt, ttl))) = tokio::time::timeout(grace, &mut icmp).await {
                                break Some((FoundBy::Icmp, irtt, ttl));
                            }
                        }
                        break Some((FoundBy::Tcp, rtt, None));
                    }
                }
                else => break None,
            }
        };
        if let Some((how, rtt, ttl)) = result {
            h.alive = true;
            h.found_by = Some(how);
            h.rtt_ms = Some(rtt.as_secs_f64() * 1000.0);
            h.ttl = ttl;
            h.os_hint = ttl.map(|t| os_from_ttl(t).to_string());
            h.last_seen = Some(Local::now());
        }
        h
    }

    async fn icmp_probe(&self, ip: IpAddr, ctx: &Ctx) -> Option<(Duration, Option<u8>)> {
        #[cfg(windows)]
        if let (true, IpAddr::V4(v4)) = (ctx.win_icmp, ip) {
            let wait = Duration::from_millis(self.opts.ping_timeout_ms);
            for _ in 0..self.opts.ping_attempts.max(1) {
                let r = tokio::task::spawn_blocking(move || crate::winping::ping(v4, wait))
                    .await
                    .ok()
                    .flatten();
                if r.is_some() {
                    return r;
                }
            }
            return None;
        }
        let client = match ip {
            IpAddr::V4(_) => ctx.icmp4.as_ref(),
            IpAddr::V6(_) => ctx.icmp6.as_ref(),
        }?;
        let mut pinger = client.pinger(ip, PingIdentifier(ctx.ident)).await;
        pinger.timeout(Duration::from_millis(self.opts.ping_timeout_ms));
        let payload = [0x4Cu8; 32];
        for seq in 0..self.opts.ping_attempts.max(1) {
            if let Ok((packet, rtt)) = pinger.ping(PingSequence(seq as u16), &payload).await {
                let ttl = match packet {
                    IcmpPacket::V4(p) => p.get_ttl(),
                    IcmpPacket::V6(p) => Some(p.get_max_hop_limit()),
                };
                return Some((rtt, ttl));
            }
        }
        None
    }

    async fn tcp_probe(&self, ip: IpAddr) -> Option<Duration> {
        if !self.opts.tcp_discovery || self.opts.discovery_ports.is_empty() {
            return None;
        }
        let wait = Duration::from_millis(self.opts.connect_timeout_ms);
        let mut attempts: FuturesUnordered<_> = self
            .opts
            .discovery_ports
            .iter()
            .map(|&port| {
                let sockets = self.sockets.clone();
                async move {
                    let _permit = sockets.acquire_owned().await.ok()?;
                    let t = Instant::now();
                    match tcp_connect(ip, port, wait).await {
                        TcpState::Silent => None,
                        _ => Some(t.elapsed()),
                    }
                }
            })
            .collect();
        while let Some(r) = attempts.next().await {
            if r.is_some() {
                return r;
            }
        }
        None
    }

    async fn details(&self, mut h: Host, ctx: &DetailCtx) -> Host {
        let ip = h.ip;
        let o = &self.opts;
        let wait = Duration::from_millis(o.connect_timeout_ms);

        let dns = async {
            if !o.resolve_hostnames {
                return None;
            }
            reverse_dns(ip).await
        };
        let nb = async {
            if !o.netbios {
                return None;
            }
            netbios::query(ip, Duration::from_millis(1500)).await
        };
        let mdns_name = async {
            if !o.mdns {
                return None;
            }
            mdns::lookup(ip, Duration::from_millis(1200)).await
        };
        let snmp_info = async {
            if !o.snmp {
                return None;
            }
            match &o.snmp_v3 {
                Some(sec) => snmp::system_info(ip, sec, Duration::from_millis(1500))
                    .await
                    .ok(),
                None if !o.snmp_community.is_empty() => {
                    snmp::query(ip, &o.snmp_community, Duration::from_millis(1500)).await
                }
                None => None,
            }
        };
        let upnp_info = async {
            match ctx.ssdp.get(&ip) {
                Some(locs) => upnp::describe(ip, locs, wait * 2).await,
                None => None,
            }
        };
        let ports = self.port_scan(ip, &o.ports, wait);
        let (dns, nb, open, mdns_name, snmp_info, upnp_info) =
            tokio::join!(dns, nb, ports, mdns_name, snmp_info, upnp_info);
        h.mdns_name = mdns_name;
        h.snmp = snmp_info;
        h.upnp = upnp_info;
        h.wsd = ctx.wsd.get(&ip).cloned();

        if h.hostname.is_none() {
            h.hostname = dns;
        }
        if let Some(nb) = nb {
            h.netbios_name = nb.name;
            h.workgroup = nb.workgroup;
            h.netbios_user = nb.user;
            h.shares_files = nb.file_server;
            // Only trust NetBIOS's MAC to flag conflicts on our own subnet, where the
            // ARP cache saw the real answering MAC; elsewhere it just fills the gap.
            if let Some(m) = nb.mac {
                if h.mac.is_none() || h.found_by != Some(FoundBy::Router) {
                    h.note_mac_claim(m);
                }
            }
        }
        h.open_ports = open
            .into_iter()
            .map(|port| OpenPort {
                port,
                service: service_name(port).to_string(),
                banner: None,
            })
            .collect();
        if h.has_port(445) || h.has_port(139) {
            h.shares_files |= h.netbios_name.is_some();
        }

        if o.banners {
            let grabs = h
                .open_ports
                .iter()
                .enumerate()
                .filter(|(_, p)| probe::speaks_first(p.port))
                .map(|(i, p)| async move { (i, probe::grab_banner(ip, p.port, wait * 2).await) })
                .collect::<FuturesUnordered<_>>()
                .collect::<Vec<_>>()
                .await;
            for (i, banner) in grabs {
                h.open_ports[i].banner = banner;
            }
        }
        let smb = h.has_port(445) || h.has_port(139);
        if o.shares && smb {
            if ctx.shares_ok {
                h.shares = shares::list(ip, Duration::from_secs(6), o.hidden_shares).await;
                h.shares_files |= !h.shares.is_empty();
            } else if !ctx.warned_shares.swap(true, Ordering::Relaxed) {
                (ctx.sink)(ScanEvent::Warning(
                    "Shared folders can't be listed: install Samba's `smbclient` \
                     (e.g. `sudo apt install smbclient`)."
                        .into(),
                ));
            }
        }
        if o.http_titles {
            let https_ports: Vec<u16> = h
                .open_ports
                .iter()
                .map(|p| p.port)
                .filter(|p| probe::is_https_port(*p))
                .collect();
            for port in https_ports {
                if let Some((http, cert)) = probe::https_info(ip, port, wait * 2).await {
                    if h.tls.is_none() {
                        h.tls = cert;
                    }
                    if let Some(info) = http {
                        h.http_server = h.http_server.take().or(info.server);
                        h.http_title = h.http_title.take().or(info.title);
                    }
                    if h.http_title.is_some() {
                        break;
                    }
                }
            }
        }
        if o.http_titles && h.http_title.is_none() {
            let http_ports: Vec<u16> = h
                .open_ports
                .iter()
                .map(|p| p.port)
                .filter(|p| probe::is_http_port(*p))
                .collect();
            for port in http_ports {
                if let Some(info) = probe::http_info(ip, port, wait * 2).await {
                    h.http_server = h.http_server.take().or(info.server);
                    h.http_title = info.title;
                    if h.http_title.is_some() {
                        break;
                    }
                }
            }
        }
        if h.os_hint.is_none() {
            h.os_hint = guess_os_from_services(&h).map(str::to_string);
        }
        h.kind = classify::classify(&h);
        h.last_seen = Some(Local::now());
        h
    }

    async fn port_scan(&self, ip: IpAddr, ports: &[u16], wait: Duration) -> Vec<u16> {
        let mut open: Vec<u16> = ports
            .iter()
            .map(|&port| {
                let sockets = self.sockets.clone();
                async move {
                    let _permit = sockets.acquire_owned().await.ok()?;
                    (tcp_connect(ip, port, wait).await == TcpState::Open).then_some(port)
                }
            })
            .collect::<FuturesUnordered<_>>()
            .filter_map(|p| async move { p })
            .collect()
            .await;
        open.sort_unstable();
        open
    }
}

/// Reverse DNS through the operating system resolver (also covers mDNS/LLMNR/NetBIOS where
/// the OS supports them). Runs on a blocking thread with a timeout.
pub async fn reverse_dns(ip: IpAddr) -> Option<String> {
    let lookup = tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&ip).ok());
    let name = tokio::time::timeout(Duration::from_secs(3), lookup)
        .await
        .ok()?
        .ok()??;
    let name = name.trim_end_matches('.').to_string();
    (name.parse::<IpAddr>().is_err() && !name.is_empty()).then_some(name)
}

fn local_hostname() -> Option<String> {
    dns_lookup::get_hostname().ok()
}

fn guess_os_from_services(h: &Host) -> Option<&'static str> {
    if h.has_port(3389) || (h.has_port(135) && h.has_port(445)) {
        Some("Windows")
    } else if h.has_port(62078) {
        Some("iOS")
    } else if h.has_port(548) {
        Some("macOS")
    } else if h.has_port(9100) || h.has_port(631) {
        Some("Printer")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[tokio::test]
    async fn scans_localhost_listener() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let opts = ScanOptions {
            icmp: false,
            arp_discovery: false,
            netbios: false,
            discovery_ports: vec![port],
            ports: vec![port],
            ..Default::default()
        };
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev = events.clone();
        let sink: EventSink = Arc::new(move |e| ev.lock().unwrap().push(format!("{e:?}")));
        let (hosts, summary) = Scanner::new(opts)
            .scan(
                vec!["127.0.0.1".parse().unwrap()],
                sink,
                CancellationToken::new(),
            )
            .await;
        assert_eq!(summary.alive, 1);
        assert_eq!(hosts[0].found_by, Some(FoundBy::Tcp));
        assert_eq!(hosts[0].open_ports[0].port, port);
        let ev = events.lock().unwrap();
        assert!(ev.first().unwrap().starts_with("Started"));
        assert!(ev.last().unwrap().starts_with("Finished"));
    }

    #[tokio::test]
    async fn cancellation_stops_quickly() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let targets = crate::targets::parse_targets("192.0.2.0/24").unwrap();
        let t = Instant::now();
        let (_, summary) = Scanner::new(ScanOptions::default())
            .scan(targets, no_events(), cancel)
            .await;
        assert!(summary.cancelled);
        assert!(t.elapsed() < Duration::from_secs(2));
    }
}
