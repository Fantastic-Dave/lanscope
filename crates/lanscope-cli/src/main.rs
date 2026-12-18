//! `lanscope` — command-line network scanner.

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use comfy_table::{presets::UTF8_FULL_CONDENSED, Cell, Color, ContentArrangement, Table};
use indicatif::{ProgressBar, ProgressStyle};
use lanscope_core::{
    export, iface, ports, targets, update, wol, CancellationToken, Host, Inventory, Mac, Phase,
    ScanEvent, ScanOptions, Scanner,
};
use std::collections::HashSet;
use std::io::IsTerminal;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "lanscope",
    version,
    about = "Fast, free and open-source network scanner",
    long_about = "Fast, free and open-source network scanner.\n\n\
        Finds live hosts with ICMP, TCP and ARP, then collects hostnames, MAC addresses, \
        vendors, NetBIOS names, open ports and web page titles.\n\n\
        Run without arguments to scan the local subnet."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Scan addresses or ranges (default: your local subnet)
    #[command(visible_alias = "s")]
    Scan(ScanArgs),
    /// List local network interfaces and their subnets
    #[command(visible_alias = "if")]
    Interfaces,
    /// Send a Wake-on-LAN magic packet
    Wol {
        /// MAC address of the machine to wake (e.g. 00:11:22:33:44:55)
        mac: String,
        /// Also send to this broadcast address (e.g. 192.168.1.255)
        #[arg(short, long)]
        broadcast: Option<std::net::Ipv4Addr>,
        /// UDP port (7 or 9)
        #[arg(short, long, default_value_t = 9)]
        port: u16,
    },
    /// Re-scan on a schedule and report devices that join or leave
    Watch {
        #[command(flatten)]
        scan: ScanArgs,
        /// Time between scans, e.g. 30s, 5m, 1h
        #[arg(short = 'e', long, default_value = "5m", value_parser = parse_interval)]
        every: Duration,
        /// POST changes as JSON to this URL (Slack, Discord, ntfy, Home Assistant…)
        #[arg(short = 'w', long)]
        webhook: Option<String>,
        /// Stop after this many scans (default: run until Ctrl+C)
        #[arg(short = 'n', long)]
        count: Option<u32>,
    },
    /// Compare two saved JSON results: joined, left and changed devices
    Diff {
        /// Earlier results (.json)
        before: PathBuf,
        /// Later results (.json)
        after: PathBuf,
        /// Print the comparison as JSON
        #[arg(long)]
        json: bool,
    },
    /// Measure latency, packet loss and jitter to one host
    Ping {
        /// IP address or host name
        host: String,
        /// Number of probes (default: until Ctrl+C)
        #[arg(short = 'c', long)]
        count: Option<u32>,
        /// Seconds between probes
        #[arg(short = 'i', long, default_value_t = 1.0)]
        interval: f64,
        /// Timeout per probe in milliseconds
        #[arg(short = 't', long, default_value_t = 1000)]
        timeout: u64,
        /// TCP port to time instead when ICMP isn't available
        #[arg(short = 'p', long, default_value_t = 80)]
        port: u16,
    },
    /// Query an SNMP agent: system info, any OIDs, table walks or its ARP table
    Snmp {
        /// IP address or host name
        host: String,
        #[command(flatten)]
        auth: SnmpAuth,
        /// Walk this OID subtree (e.g. 1.3.6.1.2.1.2.2.1.2 for interface names)
        #[arg(long, value_name = "OID")]
        walk: Option<String>,
        /// Get these OIDs
        #[arg(long, value_name = "OID", num_args = 1..)]
        get: Vec<String>,
        /// Print the device's ARP table (IP → MAC), e.g. of a router
        #[arg(long)]
        arp: bool,
    },
    /// Ask a machine about itself over SSH or WMI using a saved credential
    Query {
        /// IP address or host name
        host: Option<String>,
        /// Saved SSH or Windows credential (see `lanscope creds`); Windows without
        /// --cred uses your own Windows login
        #[arg(long, value_name = "NAME")]
        cred: Option<String>,
        /// Query Windows over WMI/CIM instead of SSH
        #[arg(long)]
        wmi: bool,
        /// Run this command over SSH instead of collecting system information
        #[arg(last = true)]
        command: Vec<String>,
        /// Forget the remembered SSH host key of this address and exit
        #[arg(long, value_name = "HOST")]
        forget_host_key: Option<String>,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Find the DHCP servers on the network (detects rogue servers); needs admin/root
    Dhcp {
        /// Seconds to wait for offers
        #[arg(short, long, default_value_t = 3)]
        wait: u64,
        /// Send to this address instead of broadcasting (testing / relays)
        #[arg(long, hide = true)]
        to: Option<std::net::SocketAddr>,
    },
    /// Saved credentials for SNMPv3, SSH and Windows queries
    #[command(visible_alias = "cred")]
    Creds {
        #[command(subcommand)]
        action: Option<CredsCmd>,
    },
    /// Remembered devices: list, name, comment or forget them
    #[command(visible_alias = "dev")]
    Devices {
        #[command(subcommand)]
        action: Option<DevicesCmd>,
    },
    /// Check for a new version of LanScope and install it
    #[command(
        long_about = "Check GitHub for a new version of LanScope and install it.\n\n\
        LanScope never checks on its own unless you turn it on with `--auto on`; then it checks \
        when it starts (at most once an hour, backing off while GitHub is unreachable) and \
        mentions a new version after the command finishes."
    )]
    Update {
        /// Only report whether there's a new version
        #[arg(long)]
        check: bool,
        /// Install without asking
        #[arg(short, long)]
        yes: bool,
        /// Check for updates when LanScope starts (off unless you turn it on)
        #[arg(long, value_name = "on|off")]
        auto: Option<OnOff>,
        /// Take updates from another GitHub repository (owner/name), or `default`
        #[arg(long, value_name = "OWNER/REPO")]
        source: Option<String>,
        /// Don't mention the latest version at startup
        #[arg(long)]
        skip: bool,
        /// Show the update settings
        #[arg(long)]
        status: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum OnOff {
    On,
    Off,
}

#[derive(Args, Clone, Default)]
struct SnmpAuth {
    /// SNMP v1/v2c community
    #[arg(short = 'C', long, default_value = "public")]
    community: String,
    /// Use SNMP v1 instead of v2c
    #[arg(long)]
    v1: bool,
    /// Use a saved SNMPv3 credential (see `lanscope creds`)
    #[arg(long, value_name = "NAME")]
    cred: Option<String>,
    /// SNMPv3 user name (passphrases from LANSCOPE_SNMP_AUTH_PASS / LANSCOPE_SNMP_PRIV_PASS)
    #[arg(long)]
    v3_user: Option<String>,
    /// SNMPv3 auth protocol: none, md5, sha, sha224, sha256, sha384, sha512
    #[arg(long, default_value = "sha")]
    v3_auth: String,
    /// SNMPv3 privacy protocol: none, des, aes
    #[arg(long, default_value = "aes")]
    v3_priv: String,
}

impl SnmpAuth {
    fn security(&self) -> Result<lanscope_core::snmp::Security> {
        use lanscope_core::snmp::{Security, V3};
        if let Some(name) = &self.cred {
            return lanscope_core::credentials::Store::load_default().snmp_security(name);
        }
        if let Some(user) = &self.v3_user {
            let auth: lanscope_core::snmp::AuthProtocol = self.v3_auth.parse()?;
            let privacy: lanscope_core::snmp::PrivProtocol = self.v3_priv.parse()?;
            let env = |k: &str| std::env::var(k).unwrap_or_default();
            return Ok(Security::V3(V3 {
                user: user.clone(),
                auth,
                auth_pass: env("LANSCOPE_SNMP_AUTH_PASS"),
                privacy,
                priv_pass: env("LANSCOPE_SNMP_PRIV_PASS"),
            }));
        }
        Ok(if self.v1 {
            Security::V1(self.community.clone())
        } else {
            Security::V2c(self.community.clone())
        })
    }
}

#[derive(Subcommand)]
enum CredsCmd {
    /// List saved credentials (passwords are never shown)
    List,
    /// Add or update a credential; passwords are asked for interactively
    Add {
        /// A name for this credential, e.g. "switches" or "office-admin"
        name: String,
        /// snmpv3, ssh or windows
        #[arg(long, value_parser = ["snmpv3", "ssh", "windows"])]
        kind: String,
        /// User name (Windows: DOMAIN\user or .\user)
        #[arg(long)]
        user: String,
        /// SNMPv3 auth protocol
        #[arg(long, default_value = "sha")]
        auth: String,
        /// SNMPv3 privacy protocol
        #[arg(long, default_value = "aes")]
        privacy: String,
        /// SSH port
        #[arg(long, default_value_t = 22)]
        port: u16,
        /// SSH private key file
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// Delete a credential and its stored passwords
    Remove { name: String },
}

#[derive(Subcommand)]
enum DevicesCmd {
    /// List every device seen in earlier scans (default)
    List,
    /// Give a device your own name (omit NAME to clear it)
    Name {
        /// MAC address, IP address or current name
        device: String,
        name: Option<String>,
    },
    /// Attach a comment to a device (omit TEXT to clear it)
    Comment {
        /// MAC address, IP address or current name
        device: String,
        text: Option<String>,
    },
    /// Forget a device
    Forget {
        /// MAC address, IP address or current name
        device: String,
    },
    /// Show where the device list is stored
    Path,
}

#[derive(Args)]
struct ScanArgs {
    /// Targets: 192.168.1.0/24, 10.0.0.1-50, 10.0.0.1-10.0.1.20, 10.0.0.*, host names.
    /// Defaults to the subnet of the default network interface.
    targets: Vec<String>,

    /// Ports to check on live hosts: "default", "all", or a list like 22,80,8000-8100
    #[arg(short, long, default_value = "default")]
    ports: String,

    /// Only find live hosts: no port scan, NetBIOS or HTTP probes
    #[arg(short = 'F', long)]
    fast: bool,

    /// TCP connect timeout in milliseconds [default: 800, or 1500 on Windows]
    #[arg(short, long)]
    timeout: Option<u64>,

    /// ICMP ping timeout in milliseconds
    #[arg(long, default_value_t = 1000)]
    ping_timeout: u64,

    /// Number of hosts probed in parallel
    #[arg(short = 'j', long, default_value_t = 256)]
    parallel: usize,

    /// Skip ICMP ping
    #[arg(long)]
    no_ping: bool,
    /// Skip TCP-based discovery
    #[arg(long)]
    no_tcp: bool,
    /// Skip reading the ARP cache
    #[arg(long)]
    no_arp: bool,
    /// Skip reverse DNS lookups
    #[arg(long)]
    no_dns: bool,
    /// Skip NetBIOS name queries
    #[arg(long)]
    no_netbios: bool,
    /// Skip HTTP/HTTPS title and banner probes
    #[arg(long)]
    no_http: bool,
    /// Skip multicast DNS (Bonjour/Avahi) names
    #[arg(long)]
    no_mdns: bool,
    /// Skip SNMP system information
    #[arg(long)]
    no_snmp: bool,
    /// SNMP read community
    #[arg(long, default_value = "public", value_name = "COMMUNITY")]
    snmp_community: String,
    /// Use this saved SNMPv3 credential instead of the community (see `lanscope creds`)
    #[arg(long, value_name = "NAME")]
    snmp_cred: Option<String>,
    /// Also read this router's ARP table over SNMP (repeatable); the gateway is always read
    #[arg(long = "router", value_name = "IP")]
    routers: Vec<IpAddr>,
    /// Don't read routers' ARP tables
    #[arg(long)]
    no_router_arp: bool,
    /// Skip UPnP/SSDP device descriptions
    #[arg(long)]
    no_upnp: bool,
    /// Skip listing SMB shared folders
    #[arg(long)]
    no_shares: bool,
    /// Also list hidden administrative shares (C$, ADMIN$…)
    #[arg(long)]
    hidden_shares: bool,
    /// Skip WS-Discovery (ONVIF cameras, Windows PCs, WSD printers)
    #[arg(long)]
    no_wsd: bool,
    /// Skip IPv6 neighbour discovery
    #[arg(long)]
    no_ipv6: bool,

    /// Don't read or update the list of remembered devices
    #[arg(long)]
    no_history: bool,
    /// Only show devices that were never seen before
    #[arg(long)]
    new: bool,

    /// Also list addresses that did not respond
    #[arg(short, long)]
    all: bool,

    /// Save results to a file; format follows the extension
    /// (.csv, .json, .html, .txt, .xml, .db for SQLite)
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Format printed to standard output
    #[arg(short, long, value_enum, default_value_t = OutFormat::Table)]
    format: OutFormat,

    /// No progress bar or live output
    #[arg(short, long)]
    quiet: bool,
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum OutFormat {
    Table,
    Csv,
    Json,
    Txt,
    Xml,
    None,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    update::cleanup_old_binaries();
    let launch_check = match &cli.command {
        Some(Command::Update { .. }) => None,
        _ => start_launch_check(),
    };
    let result = match cli.command {
        None => {
            // `lanscope` on its own = `lanscope scan` with defaults.
            #[derive(Parser)]
            struct Defaults {
                #[command(flatten)]
                scan: ScanArgs,
            }
            scan(Defaults::parse_from(["lanscope"]).scan).await
        }
        Some(Command::Scan(a)) => scan(a).await,
        Some(Command::Interfaces) => interfaces(),
        Some(Command::Devices { action }) => devices(action.unwrap_or(DevicesCmd::List)),
        Some(Command::Snmp {
            host,
            auth,
            walk,
            get,
            arp,
        }) => snmp_cmd(&host, &auth, walk, get, arp).await,
        Some(Command::Creds { action }) => creds(action.unwrap_or(CredsCmd::List)),
        Some(Command::Dhcp { wait, to }) => dhcp_cmd(wait, to).await,
        Some(Command::Query {
            host,
            cred,
            wmi,
            command,
            forget_host_key,
            json,
        }) => query_cmd(host, cred, wmi, command, forget_host_key, json).await,
        Some(Command::Watch {
            scan,
            every,
            webhook,
            count,
        }) => watch(scan, every, webhook, count).await,
        Some(Command::Diff {
            before,
            after,
            json,
        }) => diff_files(&before, &after, json),
        Some(Command::Ping {
            host,
            count,
            interval,
            timeout,
            port,
        }) => ping(&host, count, interval, timeout, port).await,
        Some(Command::Wol {
            mac,
            broadcast,
            port,
        }) => wake(&mac, broadcast, port),
        Some(Command::Update {
            check,
            yes,
            auto,
            source,
            skip,
            status,
        }) => update_cmd(check, yes, auto, source, skip, status),
    };
    finish_launch_check(launch_check);
    if let Err(e) = result {
        let broken_pipe = e.chain().any(|c| {
            c.downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::BrokenPipe)
        });
        if broken_pipe {
            std::process::exit(0); // e.g. `lanscope -f json | head`
        }
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

// ── Updates ─────────────────────────────────────────────────────────────────

/// Starts the opt-in startup check in the background, so it never slows a command down.
fn start_launch_check() -> Option<std::thread::JoinHandle<Option<update::LaunchResult>>> {
    if !std::io::stderr().is_terminal() {
        return None; // scripts and pipes don't get update chatter
    }
    if !update::Settings::load().launch_check_due(chrono::Utc::now()) {
        return None;
    }
    Some(std::thread::spawn(|| {
        update::launch_check(Duration::from_secs(8))
    }))
}

/// Mentions a new version if the background check has finished; never waits for it.
fn finish_launch_check(h: Option<std::thread::JoinHandle<Option<update::LaunchResult>>>) {
    let Some(h) = h.filter(|h| h.is_finished()) else {
        return;
    };
    let Ok(Some(r)) = h.join() else { return };
    if r.source_stopped {
        if let Err(e) = &r.result {
            eprintln!("\nnote: {e}.");
            eprintln!("      Startup update checks are paused. `lanscope update --source OWNER/REPO` sets a new source.");
        }
    } else if let (true, Ok(update::Check::Available(rel))) = (r.announce, &r.result) {
        eprintln!(
            "\nLanScope {} is available (you have {}). Run `lanscope update` to install it.",
            rel.version,
            update::CURRENT_VERSION
        );
    }
    // Network trouble at startup stays quiet; `lanscope update` reports it.
}

fn update_cmd(
    check_only: bool,
    yes: bool,
    auto: Option<OnOff>,
    source: Option<String>,
    skip: bool,
    status: bool,
) -> Result<()> {
    let mut settings = update::Settings::load();
    let changing = auto.is_some() || source.is_some();
    if let Some(a) = auto {
        settings.check_on_launch = matches!(a, OnOff::On);
        settings.asked = true;
        println!(
            "Checking for updates at startup is now {}.",
            if settings.check_on_launch {
                "on"
            } else {
                "off"
            }
        );
    }
    if let Some(src) = source {
        let src = src
            .trim()
            .trim_start_matches("https://github.com/")
            .trim_end_matches('/');
        let new = match src {
            "" | "default" | "official" => None,
            s => Some(s.to_string()),
        };
        settings.set_repo(new)?;
        println!("Updates now come from github.com/{}.", settings.repo());
    }
    if changing {
        settings.save().context("saving update settings")?;
    }
    if status {
        println!("Version:          {}", update::CURRENT_VERSION);
        println!("Update source:    github.com/{}", settings.repo());
        println!(
            "Check at startup: {}",
            match (settings.check_on_launch, settings.source_gone()) {
                (false, _) => "off".to_string(),
                (true, true) => "paused — the update source wasn't found".to_string(),
                (true, false) => "on".to_string(),
            }
        );
        let when = |t: Option<chrono::DateTime<chrono::Utc>>| {
            t.map(|t| {
                t.with_timezone(&chrono::Local)
                    .format("%Y-%m-%d %H:%M")
                    .to_string()
            })
            .unwrap_or_else(|| "never".into())
        };
        println!("Last check:       {}", when(settings.last_success));
        if settings.failures > 0 {
            println!(
                "Failed checks:    {} in a row (last {})",
                settings.failures,
                when(settings.last_failure)
            );
        }
        if let Some(v) = &settings.skip_version {
            println!("Skipped version:  {v}");
        }
        if let Some(p) = update::Settings::path() {
            println!("Settings file:    {}", p.display());
        }
    }
    if (changing || status) && !check_only && !yes && !skip {
        return Ok(());
    }

    eprintln!("Checking github.com/{} …", settings.repo());
    let check =
        update::manual_check(Duration::from_secs(20)).map_err(|e| anyhow::anyhow!("{e}"))?;
    let rel = match check {
        update::Check::UpToDate { latest } => {
            println!(
                "LanScope {} is up to date (latest release: {latest}).",
                update::CURRENT_VERSION
            );
            return Ok(());
        }
        update::Check::Available(r) => r,
    };
    println!(
        "LanScope {} is available (you have {}).",
        rel.version,
        update::CURRENT_VERSION
    );
    if let Some(when) = rel.published {
        println!(
            "Released {}",
            when.with_timezone(&chrono::Local).format("%Y-%m-%d")
        );
    }
    println!("{}", rel.page);
    let notes = rel.notes.trim();
    if !notes.is_empty() {
        println!();
        for line in notes.lines().take(25) {
            println!("  {line}");
        }
        if notes.lines().count() > 25 {
            println!("  … (full notes on the release page)");
        }
        println!();
    }
    if skip {
        let mut s = update::Settings::load();
        s.skip_version = Some(rel.version.to_string());
        s.save()?;
        println!("LanScope won't mention {} at startup again.", rel.version);
        return Ok(());
    }
    if check_only {
        return Ok(());
    }
    if let Some(why) = rel.install_blocker().or_else(update::self_update_blocker) {
        println!("Can't update automatically: {why}.");
        println!("Download it from {}", rel.page);
        return Ok(());
    }
    if !yes {
        if !std::io::stdin().is_terminal() {
            println!("Run `lanscope update --yes` to install it.");
            return Ok(());
        }
        eprint!("Install LanScope {} now? [y/N] ", rel.version);
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            println!("Not installed.");
            return Ok(());
        }
    }
    let asset = rel.asset.as_ref().expect("checked by install_blocker");
    let bar = ProgressBar::new(asset.size.max(1));
    bar.set_style(
        ProgressStyle::with_template("{bar:30} {bytes}/{total_bytes} {bytes_per_sec}")
            .unwrap_or_else(|_| ProgressStyle::default_bar()),
    );
    let result = update::install(&rel, |done, total| {
        bar.set_length(total.max(1));
        bar.set_position(done);
    });
    bar.finish_and_clear();
    let installed = result?;
    println!(
        "Installed LanScope {} (checksum verified):",
        installed.version
    );
    for p in &installed.replaced {
        println!("  {}", p.display());
    }
    println!("Restart any LanScope windows that are open to use the new version.");
    Ok(())
}

fn interfaces() -> Result<()> {
    let mut t = Table::new();
    t.load_style(UTF8_FULL_CONDENSED.with_rounded_corners())
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header([
            "",
            "Interface",
            "Address",
            "Network",
            "MAC",
            "Gateway",
            "Suggested scan",
        ]);
    for n in iface::local_networks() {
        t.add_row([
            if n.is_default { "*" } else { "" }.to_string(),
            n.description
                .clone()
                .filter(|d| !d.is_empty() && *d != n.interface)
                .map(|d| format!("{} ({d})", n.interface))
                .unwrap_or(n.interface.clone()),
            n.address.to_string(),
            n.network.trunc().to_string(),
            n.mac.map(|m| m.to_string()).unwrap_or_default(),
            n.gateway.map(|g| g.to_string()).unwrap_or_default(),
            n.suggested_range().to_string(),
        ]);
    }
    println!("{t}");
    Ok(())
}

fn wake(mac: &str, broadcast: Option<std::net::Ipv4Addr>, port: u16) -> Result<()> {
    let mac: Mac = mac.parse()?;
    let n = wol::wake(mac, broadcast, port).context("sending magic packet")?;
    println!("Magic packet for {mac} sent to {n} broadcast address(es) on UDP {port}.");
    Ok(())
}

/// Targets and options from the command line.
fn plan(a: &ScanArgs) -> Result<(Vec<IpAddr>, ScanOptions)> {
    let spec = if a.targets.is_empty() {
        iface::default_range()
            .context("could not detect a local network; give a range such as 192.168.1.0/24")?
    } else {
        a.targets.join(",")
    };
    let ips = targets::parse_targets(&spec)?;

    let port_list = if a.fast {
        Vec::new()
    } else {
        ports::parse_ports(&a.ports)?
    };
    if port_list.len() > 10_000 && ips.len() > 16 {
        bail!(
            "scanning {} ports on {} hosts would take a very long time; narrow the ports or targets",
            port_list.len(),
            ips.len()
        );
    }

    let opts = ScanOptions {
        icmp: !a.no_ping,
        tcp_discovery: !a.no_tcp,
        arp_discovery: !a.no_arp,
        ping_timeout_ms: a.ping_timeout,
        connect_timeout_ms: a
            .timeout
            .unwrap_or(ScanOptions::default().connect_timeout_ms),
        resolve_hostnames: !a.no_dns,
        netbios: !a.no_netbios && !a.fast,
        ports: port_list,
        banners: !a.no_http && !a.fast,
        http_titles: !a.no_http && !a.fast,
        mdns: !a.no_mdns && !a.fast,
        snmp: !a.no_snmp && !a.fast,
        snmp_community: a.snmp_community.clone(),
        snmp_credential: a.snmp_cred.clone(),
        snmp_v3: match &a.snmp_cred {
            Some(name) => {
                Some(lanscope_core::credentials::Store::load_default().snmp_security(name)?)
            }
            None => None,
        },
        router_arp: !a.no_router_arp && !a.fast,
        routers: a.routers.clone(),
        upnp: !a.no_upnp && !a.fast,
        shares: !a.no_shares && !a.fast,
        hidden_shares: a.hidden_shares,
        wsd: !a.no_wsd && !a.fast,
        ipv6: !a.no_ipv6,
        parallel_hosts: a.parallel.max(1),
        report_dead: a.all,
        ..Default::default()
    };
    Ok((ips, opts))
}

async fn scan(a: ScanArgs) -> Result<()> {
    let (ips, opts) = plan(&a)?;

    let interactive = std::io::stderr().is_terminal() && !a.quiet;
    let pb = if interactive {
        let pb = ProgressBar::new(ips.len() as u64);
        pb.set_style(
            ProgressStyle::with_template(
                "{spinner:.cyan} {prefix:<9} [{bar:32.cyan/blue}] {pos}/{len} {msg}",
            )?
            .progress_chars("━╸─"),
        );
        pb.enable_steady_tick(Duration::from_millis(100));
        pb.set_prefix("Discovery");
        eprintln!("Scanning {}", targets::summarize(&ips));
        Some(pb)
    } else {
        None
    };

    let cancel = CancellationToken::new();
    {
        let cancel = cancel.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                cancel.cancel();
            }
        });
    }

    let seen: Arc<Mutex<HashSet<IpAddr>>> = Default::default();
    let pb_ev = pb.clone();
    let quiet = a.quiet;
    let sink = Arc::new(move |ev: ScanEvent| match ev {
        ScanEvent::Warning(w) => match &pb_ev {
            Some(pb) => pb.println(format!("warning: {w}")),
            None if !quiet => eprintln!("warning: {w}"),
            None => {}
        },
        ScanEvent::Progress { phase, done, total } => {
            if let Some(pb) = &pb_ev {
                if phase == Phase::Details && pb.prefix() != "Details" {
                    pb.set_prefix("Details");
                    pb.set_length(total as u64);
                }
                pb.set_position(done as u64);
            }
        }
        ScanEvent::Host(h) => {
            if !h.alive {
                return;
            }
            let mut seen = seen.lock().unwrap();
            if seen.insert(h.ip) {
                if let Some(pb) = &pb_ev {
                    pb.println(format!("  + {}", h.ip));
                    pb.set_message(format!("{} up", seen.len()));
                }
            }
        }
        ScanEvent::Started { .. } | ScanEvent::Finished(_) => {}
    });

    let (mut hosts, summary) = Scanner::new(opts).scan(ips, sink, cancel).await;
    if let Some(pb) = &pb {
        pb.finish_and_clear();
    }

    if !a.no_history {
        let mut inventory = Inventory::load_default();
        for h in hosts.iter_mut() {
            inventory.annotate(h);
        }
        inventory.record(&hosts);
        if let Err(e) = inventory.save() {
            eprintln!("warning: could not save the device list: {e}");
        }
    }
    let new_count = hosts.iter().filter(|h| h.is_new).count();
    if a.new {
        hosts.retain(|h| h.is_new);
    }

    match a.format {
        OutFormat::Table => print_table(&hosts),
        OutFormat::Csv => export::write(&mut std::io::stdout(), export::Format::Csv, &hosts)?,
        OutFormat::Json => export::write(&mut std::io::stdout(), export::Format::Json, &hosts)?,
        OutFormat::Txt => export::write(&mut std::io::stdout(), export::Format::Txt, &hosts)?,
        OutFormat::Xml => export::write(&mut std::io::stdout(), export::Format::Xml, &hosts)?,
        OutFormat::None => {}
    }
    if let Some(path) = &a.output {
        export::write_file(path, &hosts).with_context(|| format!("writing {}", path.display()))?;
        if !a.quiet {
            eprintln!("Saved {} hosts to {}", hosts.len(), path.display());
        }
    }
    if !a.quiet {
        eprintln!(
            "{}{} of {} addresses up, {} open ports, {:.1}s",
            if summary.cancelled {
                "Cancelled — "
            } else {
                ""
            },
            summary.alive,
            summary.scanned,
            summary.open_ports,
            summary.elapsed_ms as f64 / 1000.0
        );
        if new_count > 0 {
            eprintln!("{new_count} new device(s) not seen in earlier scans");
        }
        for h in hosts.iter().filter(|h| !h.mac_conflict.is_empty()) {
            eprintln!(
                "warning: possible IP address conflict on {}: {} {}",
                h.ip,
                h.mac.map(|m| m.to_string()).unwrap_or_default(),
                h.conflict_text().unwrap_or_default()
            );
        }
    }
    Ok(())
}

fn devices(action: DevicesCmd) -> Result<()> {
    let mut inv = Inventory::load_default();
    let not_found = |q: &str| anyhow::anyhow!("no remembered device matches '{q}'");
    match action {
        DevicesCmd::List => {
            if inv.is_empty() {
                println!("No devices remembered yet. Run a scan first.");
                return Ok(());
            }
            let mut t = Table::new();
            t.load_style(UTF8_FULL_CONDENSED.with_rounded_corners())
                .set_content_arrangement(ContentArrangement::Dynamic)
                .set_header([
                    "Name",
                    "Seen as",
                    "MAC",
                    "Vendor",
                    "Last IP",
                    "First seen",
                    "Last seen",
                    "Scans",
                    "Comment",
                ]);
            let mut list: Vec<_> = inv.devices().collect();
            list.sort_by_key(|d| std::cmp::Reverse(d.last_seen));
            for d in list {
                t.add_row([
                    d.name.clone().unwrap_or_default(),
                    d.seen_as.clone().unwrap_or_default(),
                    d.mac.map(|m| m.to_string()).unwrap_or_default(),
                    truncate(d.vendor.as_deref().unwrap_or(""), 24),
                    d.last_ip.map(|i| i.to_string()).unwrap_or_default(),
                    d.first_seen.format("%Y-%m-%d %H:%M").to_string(),
                    d.last_seen.format("%Y-%m-%d %H:%M").to_string(),
                    d.times_seen.to_string(),
                    d.comment.clone().unwrap_or_default(),
                ]);
            }
            println!("{t}");
            return Ok(());
        }
        DevicesCmd::Name { device, name } => {
            inv.rename(&device, name.clone())
                .ok_or_else(|| not_found(&device))?;
            match name {
                Some(n) => println!("Named {device} \"{n}\""),
                None => println!("Cleared the name of {device}"),
            }
        }
        DevicesCmd::Comment { device, text } => {
            let key = inv
                .find(&device)
                .ok_or_else(|| not_found(&device))?
                .key
                .clone();
            let d = inv.get(&key).cloned().expect("just found");
            let mut h = Host::new(d.last_ip.unwrap_or(std::net::Ipv4Addr::UNSPECIFIED.into()));
            h.mac = d.mac;
            inv.set_label(&h, d.name, text);
            println!("Updated {device}");
        }
        DevicesCmd::Forget { device } => {
            let d = inv.forget(&device).ok_or_else(|| not_found(&device))?;
            println!("Forgot {}", d.name.or(d.seen_as).unwrap_or(d.key));
        }
        DevicesCmd::Path => {
            match Inventory::default_path() {
                Some(p) => println!("{}", p.display()),
                None => println!("No data folder is available on this system."),
            }
            return Ok(());
        }
    }
    inv.save().context("saving the device list")?;
    Ok(())
}

fn print_table(hosts: &[Host]) {
    let color = std::io::stdout().is_terminal();
    let show_device = hosts.iter().any(|h| h.device().is_some());
    let show_kind = hosts.iter().any(|h| h.kind.is_some());
    let show_shares = hosts.iter().any(|h| !h.shares.is_empty());
    let mut header = vec!["IP", "Name", "MAC", "Vendor"];
    if show_kind {
        header.push("Type");
    }
    if show_device {
        header.push("Device");
    }
    header.extend(["RTT", "Via", "OS", "Open ports"]);
    if show_shares {
        header.push("Shares");
    }
    header.push("Web");

    let mut t = Table::new();
    t.load_style(UTF8_FULL_CONDENSED.with_rounded_corners())
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(header);
    for h in hosts {
        let mut name = h.display_name().unwrap_or("").to_string();
        if let Some(wg) = &h.workgroup {
            name.push_str(&format!(" [{wg}]"));
        }
        if h.is_self {
            name.push_str(" (this PC)");
        } else if h.is_gateway {
            name.push_str(" (gateway)");
        }
        if h.is_new {
            name.push_str(" NEW");
        }
        if !h.mac_conflict.is_empty() {
            name.push_str(" ⚠ CONFLICT");
        }
        let ip_cell = Cell::new(h.ip);
        let ip_cell = match (color, h.alive, h.is_new) {
            (true, true, true) => ip_cell.fg(Color::Yellow),
            (true, true, false) => ip_cell.fg(Color::Green),
            (true, false, _) => ip_cell.fg(Color::DarkGrey),
            _ => ip_cell,
        };
        let web = h
            .http_title
            .clone()
            .or_else(|| h.http_server.clone())
            .or_else(|| h.tls.as_ref().and_then(|c| c.subject.clone()))
            .unwrap_or_default();
        let rtt = h
            .rtt_ms
            .map(|r| {
                if r < 1.0 {
                    "<1 ms".into()
                } else {
                    format!("{r:.0} ms")
                }
            })
            .unwrap_or_default();
        let mut row = vec![
            ip_cell,
            Cell::new(name.trim()),
            Cell::new(h.mac.map(|m| m.to_string()).unwrap_or_default()),
            Cell::new(truncate(h.vendor.as_deref().unwrap_or(""), 28)),
        ];
        if show_kind {
            row.push(Cell::new(h.kind.map(|k| k.label()).unwrap_or("")));
        }
        if show_device {
            row.push(Cell::new(truncate(&h.device().unwrap_or_default(), 36)));
        }
        row.extend([
            Cell::new(rtt),
            Cell::new(h.found_by.map(|f| f.to_string()).unwrap_or_default()),
            Cell::new(h.os_hint.as_deref().unwrap_or("")),
            Cell::new(h.ports_string()),
        ]);
        if show_shares {
            row.push(Cell::new(h.shares_string()));
        }
        row.push(Cell::new(truncate(&web, 32)));
        t.add_row(row);
    }
    println!("{t}");
}

async fn snmp_cmd(
    host: &str,
    auth: &SnmpAuth,
    walk: Option<String>,
    get: Vec<String>,
    arp: bool,
) -> Result<()> {
    use lanscope_core::snmp::{self, Session};
    let ip = *targets::parse_targets(host)?
        .first()
        .context("no address")?;
    let sec = auth.security()?;
    let wait = Duration::from_secs(2);
    if arp {
        let table = snmp::arp_table(ip, &sec, wait).await?;
        for (a, m) in &table {
            println!("{a:<15}  {m}  {}", m.vendor().unwrap_or_default());
        }
        eprintln!("{} entries", table.len());
        return Ok(());
    }
    if let Some(root) = walk {
        let root = snmp::parse_oid(&root)?;
        let mut s = Session::new(ip, sec, wait).await?;
        for (o, v) in s.walk(&root, 10_000).await? {
            println!(
                "{} = {}",
                snmp::oid_string(&o),
                v.text().unwrap_or_else(|| format!("{v:?}"))
            );
        }
        return Ok(());
    }
    if !get.is_empty() {
        let oids = get
            .iter()
            .map(|o| snmp::parse_oid(o))
            .collect::<Result<Vec<_>>>()?;
        let mut s = Session::new(ip, sec, wait).await?;
        for (o, v) in s.get(&oids).await? {
            println!(
                "{} = {}",
                snmp::oid_string(&o),
                v.text().unwrap_or_else(|| format!("{v:?}"))
            );
        }
        return Ok(());
    }
    let info = snmp::system_info(ip, &sec, wait).await?;
    let row = |k: &str, v: Option<String>| {
        if let Some(v) = v {
            println!("{k:<12} {v}");
        }
    };
    row("Name", info.name);
    row("Description", info.description);
    row("Location", info.location);
    row("Contact", info.contact);
    row("Uptime", info.uptime_secs.map(snmp::format_uptime));
    Ok(())
}

async fn query_cmd(
    host: Option<String>,
    cred: Option<String>,
    wmi: bool,
    command: Vec<String>,
    forget: Option<String>,
    json: bool,
) -> Result<()> {
    use lanscope_core::credentials::{Kind, Store};
    use lanscope_core::remote;
    if let Some(h) = forget {
        if remote::forget_host_key(&h)? {
            println!("Forgot the SSH host key of {h}.");
        } else {
            println!("No SSH host key was remembered for {h}.");
        }
        return Ok(());
    }
    let host = host.context("give a host to query")?;
    let ip = *targets::parse_targets(&host)?
        .first()
        .context("no address")?;
    let store = Store::load_default();
    let profile = match &cred {
        Some(name) => Some(
            store
                .get(name)
                .cloned()
                .with_context(|| format!("no saved credential named '{name}'"))?,
        ),
        None => None,
    };
    let secrets = match &cred {
        Some(name) => store.secrets(name)?,
        None => Default::default(),
    };
    let use_wmi = wmi || profile.as_ref().is_some_and(|p| p.kind == Kind::Windows);
    let info = if use_wmi {
        remote::wmi_info(ip, profile.as_ref().map(|p| (p, &secrets))).await?
    } else {
        let p = profile.context("SSH needs a saved credential: --cred NAME")?;
        if !command.is_empty() {
            let (out, code) = remote::ssh_run(
                ip,
                &p,
                &secrets,
                &command.join(" "),
                Duration::from_secs(15),
            )
            .await?;
            print!("{out}");
            if let Some(c) = code.filter(|c| *c != 0) {
                std::process::exit(c as i32);
            }
            return Ok(());
        }
        remote::ssh_info(ip, &p, &secrets).await?
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&info)?);
    } else {
        for (k, v) in info.rows() {
            println!("{k:<17} {v}");
        }
        eprintln!("(via {})", info.method);
    }
    Ok(())
}

async fn dhcp_cmd(wait: u64, to: Option<std::net::SocketAddr>) -> Result<()> {
    use lanscope_core::dhcp;
    let wait = Duration::from_secs(wait.max(1));
    eprintln!("Looking for DHCP servers ({}s)…", wait.as_secs());
    let offers = match to {
        Some(t) => dhcp::discover_via(&[t], wait).await?,
        None => dhcp::discover(wait).await?,
    };
    if offers.is_empty() {
        println!("No DHCP server answered.");
        return Ok(());
    }
    let mut t = Table::new();
    t.load_style(UTF8_FULL_CONDENSED.with_rounded_corners())
        .set_header([
            "Server", "Offered", "Mask", "Router", "DNS", "Lease", "Domain",
        ]);
    let ips = |v: &[std::net::Ipv4Addr]| {
        v.iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    for o in &offers {
        let server = if o.from != std::net::IpAddr::V4(o.server) {
            format!("{} (via {})", o.server, o.from)
        } else {
            o.server.to_string()
        };
        t.add_row([
            server,
            o.offered.to_string(),
            o.subnet_mask.map(|m| m.to_string()).unwrap_or_default(),
            ips(&o.routers),
            ips(&o.dns),
            o.lease_secs
                .map(|s| lanscope_core::snmp::format_uptime(s as u64))
                .unwrap_or_default(),
            o.domain.clone().unwrap_or_default(),
        ]);
    }
    println!("{t}");
    if dhcp::rogue_suspected(&offers) {
        eprintln!(
            "warning: {} DHCP servers answered. Usually there should be one — check for a rogue or misconfigured server.",
            offers.len()
        );
    }
    Ok(())
}

fn prompt_secret(label: &str) -> Result<Option<String>> {
    let p = rpassword::prompt_password(format!("{label} (leave empty to keep/skip): "))?;
    Ok((!p.is_empty()).then_some(p))
}

fn creds(action: CredsCmd) -> Result<()> {
    use lanscope_core::credentials::{Kind, Profile, Secrets, Store};
    let mut store = Store::load_default();
    match action {
        CredsCmd::List => {
            let mut t = Table::new();
            t.load_style(UTF8_FULL_CONDENSED.with_rounded_corners())
                .set_header(["Name", "Type", "User", "Details"]);
            for p in store.profiles() {
                let details = match p.kind {
                    Kind::Snmpv3 => format!(
                        "auth {}, privacy {}",
                        p.snmp_auth.label(),
                        p.snmp_privacy.label()
                    ),
                    Kind::Ssh => match &p.key_file {
                        Some(k) => format!("port {}, key {}", p.port, k.display()),
                        None => format!("port {}", p.port),
                    },
                    Kind::Windows => String::new(),
                };
                t.add_row([
                    p.name.clone(),
                    p.kind.label().into(),
                    p.username.clone(),
                    details,
                ]);
            }
            println!("{t}");
            eprintln!("Passwords are kept in the {}.", store.secret_backend_name());
        }
        CredsCmd::Add {
            name,
            kind,
            user,
            auth,
            privacy,
            port,
            key,
        } => {
            let kind = match kind.as_str() {
                "snmpv3" => Kind::Snmpv3,
                "ssh" => Kind::Ssh,
                _ => Kind::Windows,
            };
            let mut p = Profile::new(&name, kind, &user);
            p.port = port;
            p.key_file = key;
            let mut secrets = Secrets::default();
            match kind {
                Kind::Snmpv3 => {
                    p.snmp_auth = auth.parse()?;
                    p.snmp_privacy = privacy.parse()?;
                    if p.snmp_auth != lanscope_core::snmp::AuthProtocol::None {
                        secrets.password = prompt_secret("Authentication passphrase")?;
                    }
                    if p.snmp_privacy != lanscope_core::snmp::PrivProtocol::None {
                        secrets.privacy = prompt_secret("Privacy passphrase")?;
                    }
                }
                Kind::Ssh if p.key_file.is_some() => {
                    secrets.password = prompt_secret("Key passphrase")?;
                }
                _ => secrets.password = prompt_secret("Password")?,
            }
            store.save(p, &secrets)?;
            println!(
                "Saved '{name}' (passwords in the {}).",
                store.secret_backend_name()
            );
        }
        CredsCmd::Remove { name } => {
            if store.remove(&name)? {
                println!("Removed '{name}'.");
            } else {
                bail!("no saved credential named '{name}'");
            }
        }
    }
    Ok(())
}

fn parse_interval(s: &str) -> std::result::Result<Duration, String> {
    let s = s.trim();
    let (num, unit) = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .map(|i| s.split_at(i))
        .unwrap_or((s, "m"));
    let n: f64 = num.parse().map_err(|_| format!("bad interval '{s}'"))?;
    let secs = match unit.trim() {
        "s" | "sec" | "secs" => n,
        "m" | "min" | "mins" | "" => n * 60.0,
        "h" | "hr" | "hours" => n * 3600.0,
        u => return Err(format!("unknown unit '{u}' (use s, m or h)")),
    };
    if secs < 10.0 {
        return Err("the interval must be at least 10 seconds".into());
    }
    Ok(Duration::from_secs_f64(secs))
}

fn stamp() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

async fn watch(
    a: ScanArgs,
    every: Duration,
    webhook: Option<String>,
    count: Option<u32>,
) -> Result<()> {
    let (ips, opts) = plan(&a)?;
    let quiet = a.quiet;
    let cancel = CancellationToken::new();
    {
        let cancel = cancel.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                cancel.cancel();
            }
        });
    }
    eprintln!(
        "Watching {} every {}s — Ctrl+C to stop{}",
        targets::summarize(&ips),
        every.as_secs(),
        if webhook.is_some() {
            " (webhook on)"
        } else {
            ""
        }
    );

    let mut previous: Option<Vec<Host>> = None;
    let mut round = 0u32;
    loop {
        round += 1;
        let scanner = Scanner::new(opts.clone());
        let (mut hosts, summary) = scanner
            .scan(ips.clone(), lanscope_core::no_events(), cancel.clone())
            .await;
        if summary.cancelled {
            break;
        }
        let mut inventory = (!a.no_history).then(Inventory::load_default);
        if let Some(inv) = &inventory {
            for h in hosts.iter_mut() {
                inv.annotate(h);
            }
        }
        let alive: Vec<Host> = hosts.iter().filter(|h| h.alive).cloned().collect();
        let d = match &previous {
            None => {
                // First round: only devices never seen in any earlier scan are news.
                let fresh: Vec<Host> = alive.iter().filter(|h| h.is_new).cloned().collect();
                println!("{}  {} devices up", stamp(), alive.len());
                lanscope_core::ScanDiff {
                    joined: fresh,
                    ..Default::default()
                }
            }
            Some(prev) => lanscope_core::diff(prev, &alive),
        };
        for line in d.lines() {
            let new = d
                .joined
                .iter()
                .any(|h| h.is_new && line.contains(&format!(" {} ", h.ip)));
            println!(
                "{}  {line}{}",
                stamp(),
                if new { "  [never seen before]" } else { "" }
            );
        }
        if previous.is_some() && d.is_empty() && !quiet {
            eprintln!("{}  no changes ({} up)", stamp(), alive.len());
        }
        if let (Some(url), false) = (&webhook, d.is_empty()) {
            let title = format!("{} on {}", d.headline(), targets::summarize(&ips));
            if let Err(e) = lanscope_core::notify::send(url, &title, &d).await {
                eprintln!("{}  warning: webhook failed: {e:#}", stamp());
            }
        }
        if let Some(inv) = inventory.as_mut() {
            inv.record(&hosts);
            if let Err(e) = inv.save() {
                eprintln!("warning: could not save the device list: {e}");
            }
        }
        if let Some(path) = &a.output {
            export::write_file(path, &hosts)
                .with_context(|| format!("writing {}", path.display()))?;
        }
        previous = Some(alive);
        if count.is_some_and(|c| round >= c) {
            break;
        }
        tokio::select! {
            _ = tokio::time::sleep(every) => {}
            _ = cancel.cancelled() => break,
        }
    }
    Ok(())
}

fn diff_files(before: &std::path::Path, after: &std::path::Path, json: bool) -> Result<()> {
    let a = lanscope_core::diff::load_results(before)
        .with_context(|| format!("reading {}", before.display()))?;
    let b = lanscope_core::diff::load_results(after)
        .with_context(|| format!("reading {}", after.display()))?;
    let d = lanscope_core::diff(&a, &b);
    if json {
        println!("{}", serde_json::to_string_pretty(&d)?);
        return Ok(());
    }
    for line in d.lines() {
        println!("{line}");
    }
    eprintln!("{} ({} unchanged)", d.headline(), d.unchanged);
    Ok(())
}

async fn ping(
    host: &str,
    count: Option<u32>,
    interval: f64,
    timeout: u64,
    port: u16,
) -> Result<()> {
    use lanscope_core::monitor::{Pinger, Stats};
    let ip = *targets::parse_targets(host)?
        .first()
        .context("no address to ping")?;
    let mut pinger = Pinger::new(ip, Some(port), Duration::from_millis(timeout));
    let mut stats = Stats::default();
    println!("PING {ip} using {}", pinger.method());
    let cancel = CancellationToken::new();
    {
        let cancel = cancel.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                cancel.cancel();
            }
        });
    }
    let gap = Duration::from_secs_f64(interval.max(0.2));
    loop {
        let started = std::time::Instant::now();
        let rtt = tokio::select! {
            r = pinger.ping() => r,
            _ = cancel.cancelled() => break,
        };
        stats.record(rtt);
        match rtt {
            Some(d) => println!(
                "reply from {ip}: seq={} time={:.2} ms",
                stats.sent,
                d.as_secs_f64() * 1000.0
            ),
            None => println!("timeout: seq={}", stats.sent),
        }
        if count.is_some_and(|c| stats.sent >= c) {
            break;
        }
        let wait = gap.saturating_sub(started.elapsed());
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = cancel.cancelled() => break,
        }
    }
    println!("\n--- {ip} statistics ---");
    println!(
        "{} sent, {} received, {:.1}% loss",
        stats.sent,
        stats.received,
        stats.loss_pct()
    );
    if let (Some(min), Some(avg), Some(max)) = (stats.min_ms, stats.avg_ms(), stats.max_ms) {
        println!(
            "rtt min/avg/max = {min:.2}/{avg:.2}/{max:.2} ms, jitter {:.2} ms — {}",
            stats.jitter_ms,
            stats.quality()
        );
    }
    Ok(())
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(n.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}
