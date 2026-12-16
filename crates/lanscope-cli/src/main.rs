//! `lanscope` — command-line network scanner.

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use comfy_table::{presets::UTF8_FULL_CONDENSED, Cell, Color, ContentArrangement, Table};
use indicatif::{ProgressBar, ProgressStyle};
use lanscope_core::{
    export, iface, ports, targets, wol, CancellationToken, Host, Mac, Phase, ScanEvent,
    ScanOptions, Scanner,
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
    /// Skip HTTP title and banner probes
    #[arg(long)]
    no_http: bool,

    /// Also list addresses that did not respond
    #[arg(short, long)]
    all: bool,

    /// Save results to a file; format follows the extension (.csv, .json, .html)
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
    None,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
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
        Some(Command::Wol {
            mac,
            broadcast,
            port,
        }) => wake(&mac, broadcast, port),
    };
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

async fn scan(a: ScanArgs) -> Result<()> {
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
        parallel_hosts: a.parallel.max(1),
        report_dead: a.all,
        ..Default::default()
    };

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

    let (hosts, summary) = Scanner::new(opts).scan(ips, sink, cancel).await;
    if let Some(pb) = &pb {
        pb.finish_and_clear();
    }

    match a.format {
        OutFormat::Table => print_table(&hosts),
        OutFormat::Csv => export::write(&mut std::io::stdout(), export::Format::Csv, &hosts)?,
        OutFormat::Json => export::write(&mut std::io::stdout(), export::Format::Json, &hosts)?,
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
    }
    Ok(())
}

fn print_table(hosts: &[Host]) {
    let color = std::io::stdout().is_terminal();
    let mut t = Table::new();
    t.load_style(UTF8_FULL_CONDENSED.with_rounded_corners())
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header([
            "IP",
            "Name",
            "MAC",
            "Vendor",
            "RTT",
            "Via",
            "OS",
            "Open ports",
            "Web",
        ]);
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
        let ip_cell = Cell::new(h.ip);
        let ip_cell = match (color, h.alive) {
            (true, true) => ip_cell.fg(Color::Green),
            (true, false) => ip_cell.fg(Color::DarkGrey),
            _ => ip_cell,
        };
        let web = match (&h.http_title, &h.http_server) {
            (Some(t), _) => t.clone(),
            (None, Some(s)) => s.clone(),
            _ => String::new(),
        };
        t.add_row(vec![
            ip_cell,
            Cell::new(name.trim()),
            Cell::new(h.mac.map(|m| m.to_string()).unwrap_or_default()),
            Cell::new(truncate(h.vendor.as_deref().unwrap_or(""), 28)),
            Cell::new(
                h.rtt_ms
                    .map(|r| {
                        if r < 1.0 {
                            "<1 ms".into()
                        } else {
                            format!("{r:.0} ms")
                        }
                    })
                    .unwrap_or_default(),
            ),
            Cell::new(h.found_by.map(|f| f.to_string()).unwrap_or_default()),
            Cell::new(h.os_hint.as_deref().unwrap_or("")),
            Cell::new(h.ports_string()),
            Cell::new(truncate(&web, 32)),
        ]);
    }
    println!("{t}");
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
