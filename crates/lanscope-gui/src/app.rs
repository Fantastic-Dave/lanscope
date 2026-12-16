//! The main window.

use crate::launch;
use eframe::egui::{self, Color32, RichText, Sense};
use egui_extras::{Column, TableBuilder};
use lanscope_core::iface::{self, LocalNetwork};
use lanscope_core::{
    export, ports, targets, wol, CancellationToken, Host, Mac, Phase, ScanEvent, ScanOptions,
    Scanner, Summary,
};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Instant;

const SETTINGS_KEY: &str = "lanscope.settings";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
enum ThemeChoice {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
struct Settings {
    range: String,
    ports: String,
    opts: ScanOptions,
    theme: ThemeChoice,
    show_dead: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            range: iface::default_range().unwrap_or_else(|| "192.168.1.0/24".into()),
            ports: "default".into(),
            opts: ScanOptions::default(),
            theme: ThemeChoice::System,
            show_dead: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Col {
    Ip,
    Name,
    Mac,
    Vendor,
    Workgroup,
    Rtt,
    Via,
    Os,
    Ports,
    Web,
}

const COLUMNS: [(Col, &str); 10] = [
    (Col::Ip, "IP address"),
    (Col::Name, "Host name"),
    (Col::Mac, "MAC address"),
    (Col::Vendor, "Vendor"),
    (Col::Workgroup, "Workgroup"),
    (Col::Rtt, "Response"),
    (Col::Via, "Via"),
    (Col::Os, "OS"),
    (Col::Ports, "Open ports"),
    (Col::Web, "Web page"),
];

/// Things the user asked for from inside the table, applied after drawing it.
enum Action {
    Select(IpAddr),
    Details(IpAddr),
    Rescan(IpAddr),
    Wake(Mac),
    Launch(Result<(), String>),
}

pub struct App {
    rt: tokio::runtime::Runtime,
    settings: Settings,
    networks: Vec<LocalNetwork>,

    hosts: Vec<Host>,
    index: HashMap<IpAddr, usize>,

    rx: Option<mpsc::Receiver<ScanEvent>>,
    cancel: Option<CancellationToken>,
    phase: Phase,
    progress: (usize, usize),
    started: Option<Instant>,
    last_summary: Option<Summary>,

    message: Option<(String, bool)>, // (text, is_error)
    warnings: Vec<String>,
    filter: String,
    only_with_ports: bool,
    sort: (Col, bool),
    selected: Option<IpAddr>,
    details: Option<IpAddr>,
    show_options: bool,
    show_about: bool,
    wol_input: Option<String>,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let settings: Settings = cc
            .storage
            .and_then(|s| eframe::get_value(s, SETTINGS_KEY))
            .unwrap_or_default();
        apply_theme(&cc.egui_ctx, settings.theme);
        cc.egui_ctx.global_style_mut(|s| {
            s.spacing.item_spacing = egui::vec2(8.0, 6.0);
            s.spacing.button_padding = egui::vec2(10.0, 4.0);
        });

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(4)
            .thread_name("lanscope-scan")
            .build()
            .expect("failed to start async runtime");

        App {
            rt,
            settings,
            networks: iface::local_networks(),
            hosts: Vec::new(),
            index: HashMap::new(),
            rx: None,
            cancel: None,
            phase: Phase::Discovery,
            progress: (0, 0),
            started: None,
            last_summary: None,
            message: None,
            warnings: Vec::new(),
            filter: String::new(),
            only_with_ports: false,
            sort: (Col::Ip, true),
            selected: None,
            details: None,
            show_options: false,
            show_about: false,
            wol_input: None,
        }
    }

    fn scanning(&self) -> bool {
        self.rx.is_some()
    }

    // ── Scanning ────────────────────────────────────────────────────────────

    fn start_full_scan(&mut self, ctx: &egui::Context) {
        let ips = match targets::parse_targets(&self.settings.range) {
            Ok(ips) => ips,
            Err(e) => {
                self.message = Some((format!("Range: {e}"), true));
                return;
            }
        };
        self.hosts.clear();
        self.index.clear();
        self.selected = None;
        self.details = None;
        self.warnings.clear();
        self.start(ctx, ips);
    }

    fn rescan(&mut self, ctx: &egui::Context, ip: IpAddr) {
        if !self.scanning() {
            self.start(ctx, vec![ip]);
        }
    }

    fn start(&mut self, ctx: &egui::Context, ips: Vec<IpAddr>) {
        let ports = match ports::parse_ports(&self.settings.ports) {
            Ok(p) => p,
            Err(e) => {
                self.message = Some((e.to_string(), true));
                return;
            }
        };
        let mut opts = self.settings.opts.clone();
        opts.ports = ports;
        opts.report_dead = self.settings.show_dead || ips.len() == 1;

        let (tx, rx) = mpsc::channel();
        let repaint = ctx.clone();
        let sink = Arc::new(move |ev: ScanEvent| {
            let _ = tx.send(ev);
            repaint.request_repaint();
        });
        let cancel = CancellationToken::new();
        let scanner = Scanner::new(opts);
        let token = cancel.clone();
        self.rt.spawn(async move {
            scanner.scan(ips, sink, token).await;
        });

        self.rx = Some(rx);
        self.cancel = Some(cancel);
        self.phase = Phase::Discovery;
        self.progress = (0, 0);
        self.started = Some(Instant::now());
        self.message = None;
    }

    fn stop(&mut self) {
        if let Some(c) = &self.cancel {
            c.cancel();
        }
    }

    fn pump_events(&mut self) {
        let Some(rx) = &self.rx else { return };
        let mut finished = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                ScanEvent::Started { total } => self.progress = (0, total),
                ScanEvent::Progress { phase, done, total } => {
                    self.phase = phase;
                    self.progress = (done, total);
                }
                ScanEvent::Host(h) => {
                    let h = *h;
                    match self.index.get(&h.ip) {
                        Some(&i) => self.hosts[i] = h,
                        None => {
                            self.index.insert(h.ip, self.hosts.len());
                            self.hosts.push(h);
                        }
                    }
                }
                ScanEvent::Warning(w) => {
                    if !self.warnings.contains(&w) {
                        self.warnings.push(w);
                    }
                }
                ScanEvent::Finished(s) => {
                    self.last_summary = Some(s);
                    finished = true;
                }
            }
        }
        if finished {
            self.rx = None;
            self.cancel = None;
        }
    }

    // ── Export / WoL ────────────────────────────────────────────────────────

    fn export(&mut self, format: export::Format) {
        if self.hosts.is_empty() {
            self.message = Some(("Nothing to export yet — run a scan first.".into(), true));
            return;
        }
        let (name, ext, label) = match format {
            export::Format::Csv => ("lanscope.csv", "csv", "CSV"),
            export::Format::Json => ("lanscope.json", "json", "JSON"),
            export::Format::Html => ("lanscope.html", "html", "HTML report"),
        };
        let Some(path) = rfd::FileDialog::new()
            .add_filter(label, &[ext])
            .set_file_name(name)
            .save_file()
        else {
            return;
        };
        let mut hosts = self.hosts.clone();
        hosts.sort_by_key(|h| h.ip);
        self.message = Some(match export::write_file(&path, &hosts) {
            Ok(()) => (
                format!("Saved {} hosts to {}", hosts.len(), path.display()),
                false,
            ),
            Err(e) => (format!("Export failed: {e}"), true),
        });
    }

    fn wake(&mut self, mac: Mac) {
        self.message = Some(match wol::wake(mac, None, 9) {
            Ok(n) => (
                format!("Wake-on-LAN packet for {mac} sent ({n} broadcasts)"),
                false,
            ),
            Err(e) => (format!("Wake-on-LAN failed: {e}"), true),
        });
    }

    // ── UI pieces ───────────────────────────────────────────────────────────

    fn menu_bar(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button("File", |ui| {
                if ui.button("Export as CSV…").clicked() {
                    ui.close();
                    self.export(export::Format::Csv);
                }
                if ui.button("Export as JSON…").clicked() {
                    ui.close();
                    self.export(export::Format::Json);
                }
                if ui.button("Export as HTML report…").clicked() {
                    ui.close();
                    self.export(export::Format::Html);
                }
                ui.separator();
                if ui.button("Clear results").clicked() {
                    ui.close();
                    self.hosts.clear();
                    self.index.clear();
                    self.selected = None;
                    self.last_summary = None;
                }
                ui.separator();
                if ui.button("Quit").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
            ui.menu_button("Scan", |ui| {
                let scanning = self.scanning();
                if ui
                    .add_enabled(
                        !scanning,
                        egui::Button::new("Start scan").shortcut_text("Enter"),
                    )
                    .clicked()
                {
                    ui.close();
                    self.start_full_scan(&ctx);
                }
                if ui
                    .add_enabled(scanning, egui::Button::new("Stop").shortcut_text("Esc"))
                    .clicked()
                {
                    ui.close();
                    self.stop();
                }
                ui.separator();
                if ui.button("Wake-on-LAN…").clicked() {
                    ui.close();
                    self.wol_input = Some(String::new());
                }
                if ui.button("Options…").clicked() {
                    ui.close();
                    self.show_options = true;
                }
                if ui.button("Refresh network interfaces").clicked() {
                    ui.close();
                    self.networks = iface::local_networks();
                }
            });
            ui.menu_button("View", |ui| {
                ui.checkbox(
                    &mut self.settings.show_dead,
                    "Include hosts that don't respond",
                );
                ui.checkbox(&mut self.only_with_ports, "Only hosts with open ports");
                ui.separator();
                let mut theme = self.settings.theme;
                ui.radio_value(&mut theme, ThemeChoice::System, "Follow system theme");
                ui.radio_value(&mut theme, ThemeChoice::Light, "Light");
                ui.radio_value(&mut theme, ThemeChoice::Dark, "Dark");
                if theme != self.settings.theme {
                    self.settings.theme = theme;
                    apply_theme(&ctx, theme);
                }
            });
            ui.menu_button("Help", |ui| {
                if ui.button("About LanScope").clicked() {
                    ui.close();
                    self.show_about = true;
                }
                if ui.button("Project website").clicked() {
                    ui.close();
                    let _ = open::that_detached(env!("CARGO_PKG_REPOSITORY"));
                }
            });
        });
    }

    fn toolbar(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label("Range");
            let range = ui.add(
                egui::TextEdit::singleline(&mut self.settings.range)
                    .hint_text("192.168.1.0/24, 10.0.0.1-50, nas.local")
                    .desired_width(260.0),
            );
            if range.lost_focus()
                && ui.input(|i| i.key_pressed(egui::Key::Enter))
                && !self.scanning()
            {
                self.start_full_scan(&ctx);
            }

            egui::ComboBox::from_id_salt("networks")
                .selected_text("Detected networks")
                .width(170.0)
                .show_ui(ui, |ui| {
                    if self.networks.is_empty() {
                        ui.label("No IPv4 networks found");
                    }
                    for n in &self.networks {
                        let r = n.suggested_range().to_string();
                        if ui
                            .selectable_label(self.settings.range == r, n.label())
                            .on_hover_text(format!(
                                "Scan {r}{}",
                                n.gateway
                                    .map(|g| format!("\nGateway {g}"))
                                    .unwrap_or_default()
                            ))
                            .clicked()
                        {
                            self.settings.range = r;
                        }
                    }
                });

            ui.separator();
            ui.label("Ports");
            ui.add(
                egui::TextEdit::singleline(&mut self.settings.ports)
                    .hint_text("default, 22,80,443, 1-1024")
                    .desired_width(150.0),
            )
            .on_hover_text("“default” = common LAN services, “all” = 1–65535, or a list like 22,80,8000-8100. Leave empty to skip port scanning.");

            ui.separator();
            if self.scanning() {
                let stop = egui::Button::new(RichText::new("■  Stop").strong())
                    .fill(Color32::from_rgb(190, 60, 60));
                if ui.add(stop).clicked() {
                    self.stop();
                }
            } else {
                let start = egui::Button::new(
                    RichText::new("▶  Start scan").strong().color(Color32::WHITE),
                )
                .fill(Color32::from_rgb(38, 120, 200));
                if ui.add(start).clicked() {
                    self.start_full_scan(&ctx);
                }
            }
            if ui.button("⚙ Options").clicked() {
                self.show_options = !self.show_options;
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.filter)
                        .hint_text("🔍 Filter results")
                        .desired_width(180.0),
                );
            });
        });
        ui.add_space(4.0);
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if self.scanning() {
                let (done, total) = self.progress;
                let frac = if total == 0 {
                    0.0
                } else {
                    done as f32 / total as f32
                };
                let label = match self.phase {
                    Phase::Discovery => format!("Finding hosts… {done}/{total}"),
                    Phase::Details => format!("Collecting details… {done}/{total}"),
                };
                ui.add(
                    egui::ProgressBar::new(frac)
                        .desired_width(260.0)
                        .text(label)
                        .animate(true),
                );
                if let Some(t) = self.started {
                    ui.label(format!("{:.1} s", t.elapsed().as_secs_f32()));
                }
                ui.label(format!(
                    "{} up",
                    self.hosts.iter().filter(|h| h.alive).count()
                ));
            } else if let Some(s) = &self.last_summary {
                ui.label(format!(
                    "{}{} of {} addresses up · {} open ports · {:.1} s",
                    if s.cancelled { "Stopped — " } else { "" },
                    s.alive,
                    s.scanned,
                    s.open_ports,
                    s.elapsed_ms as f64 / 1000.0
                ));
            } else {
                ui.label("Ready. Pick a range and press Start scan.");
            }

            if let Some((msg, err)) = &self.message {
                ui.separator();
                let color = if *err {
                    ui.visuals().error_fg_color
                } else {
                    ui.visuals().text_color()
                };
                ui.label(RichText::new(msg).color(color));
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if !self.warnings.is_empty() {
                    ui.label(
                        RichText::new(format!("⚠ {}", self.warnings.len()))
                            .color(ui.visuals().warn_fg_color),
                    )
                    .on_hover_text(self.warnings.join("\n\n"));
                }
            });
        });
    }

    fn visible_rows(&self) -> Vec<usize> {
        let needle = self.filter.trim().to_lowercase();
        let mut rows: Vec<usize> = self
            .hosts
            .iter()
            .enumerate()
            .filter(|(_, h)| h.alive || self.settings.show_dead)
            .filter(|(_, h)| !self.only_with_ports || !h.open_ports.is_empty())
            .filter(|(_, h)| needle.is_empty() || search_text(h).contains(&needle))
            .map(|(i, _)| i)
            .collect();
        let (col, asc) = self.sort;
        rows.sort_by(|&a, &b| {
            let o = compare(&self.hosts[a], &self.hosts[b], col);
            if asc {
                o
            } else {
                o.reverse()
            }
        });
        rows
    }

    fn results_table(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        let rows = self.visible_rows();
        if rows.is_empty() {
            ui.centered_and_justified(|ui| {
                let text = if self.scanning() {
                    "Scanning… hosts will appear here as they answer."
                } else if self.hosts.is_empty() {
                    "No results yet."
                } else {
                    "No hosts match the current filter."
                };
                ui.label(RichText::new(text).weak());
            });
            return None;
        }

        let mut action = None;
        let mut sort_click = None;
        let row_h = ui.text_style_height(&egui::TextStyle::Body) + 8.0;
        let hosts = &self.hosts;
        let selected = self.selected;
        let sort = self.sort;
        let green = Color32::from_rgb(52, 168, 83);
        let grey = ui.visuals().weak_text_color();

        // Non-selectable labels let clicks reach the row (select / double-click / menu).
        ui.style_mut().interaction.selectable_labels = false;
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .sense(Sense::click())
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(130.0).at_least(110.0))
            .column(Column::initial(165.0).at_least(80.0).clip(true))
            .column(Column::initial(135.0).at_least(80.0))
            .column(Column::initial(150.0).at_least(60.0).clip(true))
            .column(Column::initial(90.0).at_least(50.0).clip(true))
            .column(Column::initial(68.0).at_least(50.0))
            .column(Column::initial(42.0).at_least(36.0))
            .column(Column::initial(105.0).at_least(40.0).clip(true))
            .column(Column::initial(160.0).at_least(60.0).clip(true))
            .column(Column::remainder().at_least(80.0).clip(true))
            .header(row_h + 2.0, |mut header| {
                for (col, title) in COLUMNS {
                    header.col(|ui| {
                        let arrow = match sort {
                            (c, true) if c == col => " ▲",
                            (c, false) if c == col => " ▼",
                            _ => "",
                        };
                        let btn =
                            egui::Button::new(RichText::new(format!("{title}{arrow}")).strong())
                                .frame(false);
                        if ui.add(btn).clicked() {
                            sort_click = Some(col);
                        }
                    });
                }
            })
            .body(|body| {
                body.rows(row_h, rows.len(), |mut row| {
                    let h = &hosts[rows[row.index()]];
                    row.set_selected(selected == Some(h.ip));

                    row.col(|ui| {
                        let dot = if h.alive { green } else { grey };
                        ui.label(RichText::new("●").color(dot));
                        ui.label(RichText::new(h.ip.to_string()).monospace());
                    });
                    row.col(|ui| {
                        let mut name = h.display_name().unwrap_or("").to_string();
                        if h.is_self {
                            name.push_str("  (this computer)");
                        } else if h.is_gateway {
                            name.push_str("  (gateway)");
                        }
                        ui.label(name.trim());
                    });
                    row.col(|ui| {
                        if let Some(m) = h.mac {
                            ui.label(RichText::new(m.to_string()).monospace());
                        }
                    });
                    row.col(|ui| {
                        ui.label(h.vendor.as_deref().unwrap_or(""));
                    });
                    row.col(|ui| {
                        ui.label(h.workgroup.as_deref().unwrap_or(""));
                    });
                    row.col(|ui| {
                        if let Some(r) = h.rtt_ms {
                            ui.label(if r < 1.0 {
                                "<1 ms".to_string()
                            } else {
                                format!("{r:.0} ms")
                            });
                        }
                    });
                    row.col(|ui| {
                        ui.label(
                            RichText::new(h.found_by.map(|f| f.to_string()).unwrap_or_default())
                                .weak(),
                        );
                    });
                    row.col(|ui| {
                        ui.label(h.os_hint.as_deref().unwrap_or(""));
                    });
                    row.col(|ui| {
                        ui.label(h.ports_string());
                    });
                    row.col(|ui| {
                        let web = h
                            .http_title
                            .as_deref()
                            .or(h.http_server.as_deref())
                            .unwrap_or("");
                        ui.label(web);
                    });

                    let resp = row.response();
                    if resp.clicked() {
                        action = Some(Action::Select(h.ip));
                    }
                    if resp.double_clicked() {
                        action = Some(Action::Details(h.ip));
                    }
                    resp.context_menu(|ui| {
                        if let Some(a) = host_menu(ui, h) {
                            action = Some(a);
                        }
                    });
                });
            });

        if let Some(col) = sort_click {
            self.sort = if self.sort.0 == col {
                (col, !self.sort.1)
            } else {
                (col, true)
            };
        }
        action
    }

    fn options_window(&mut self, ctx: &egui::Context) {
        let mut open = self.show_options;
        egui::Window::new("Scan options")
            .open(&mut open)
            .resizable(false)
            .collapsible(false)
            .show(ctx, |ui| {
                let o = &mut self.settings.opts;
                ui.heading("Finding hosts");
                ui.checkbox(&mut o.icmp, "ICMP ping");
                ui.checkbox(
                    &mut o.tcp_discovery,
                    "TCP probe (works when ping is blocked)",
                );
                ui.checkbox(
                    &mut o.arp_discovery,
                    "ARP cache (finds firewalled hosts on this subnet)",
                );
                egui::Grid::new("timeouts").num_columns(2).show(ui, |ui| {
                    ui.label("Ping timeout");
                    ui.add(egui::Slider::new(&mut o.ping_timeout_ms, 100..=5000).suffix(" ms"));
                    ui.end_row();
                    ui.label("Ping attempts");
                    ui.add(egui::Slider::new(&mut o.ping_attempts, 1..=5));
                    ui.end_row();
                    ui.label("TCP timeout");
                    ui.add(egui::Slider::new(&mut o.connect_timeout_ms, 100..=5000).suffix(" ms"));
                    ui.end_row();
                    ui.label("Parallel hosts");
                    ui.add(egui::Slider::new(&mut o.parallel_hosts, 1..=1024));
                    ui.end_row();
                    ui.label("Max sockets");
                    ui.add(egui::Slider::new(&mut o.max_sockets, 16..=2000));
                    ui.end_row();
                });
                ui.separator();
                ui.heading("Details for live hosts");
                ui.checkbox(&mut o.resolve_hostnames, "Resolve host names (DNS)");
                ui.checkbox(&mut o.netbios, "NetBIOS names, workgroup and user");
                ui.checkbox(&mut o.http_titles, "Web page titles");
                ui.checkbox(&mut o.banners, "Service banners (SSH, FTP, SMTP…)");
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("Restore defaults").clicked() {
                        *o = ScanOptions::default();
                    }
                    if ui
                        .button("Fast mode")
                        .on_hover_text("Discovery only: no ports, NetBIOS or web")
                        .clicked()
                    {
                        self.settings.ports.clear();
                        o.netbios = false;
                        o.http_titles = false;
                        o.banners = false;
                    }
                });
            });
        self.show_options = open;
    }

    fn details_window(&mut self, ctx: &egui::Context) -> Option<Action> {
        let ip = self.details?;
        let Some(h) = self.index.get(&ip).map(|&i| self.hosts[i].clone()) else {
            self.details = None;
            return None;
        };
        let mut open = true;
        let mut action = None;
        egui::Window::new(format!("Host {ip}"))
            .id(egui::Id::unique("lanscope-details-window"))
            .open(&mut open)
            .default_width(420.0)
            .show(ctx, |ui| {
                egui::Grid::new("host-grid")
                    .num_columns(2)
                    .striped(true)
                    .show(ui, |ui| {
                        let mut row = |k: &str, v: Option<String>| {
                            if let Some(v) = v.filter(|v| !v.is_empty()) {
                                ui.label(RichText::new(k).strong());
                                ui.label(v);
                                ui.end_row();
                            }
                        };
                        row(
                            "Status",
                            Some(if h.alive {
                                "Up".into()
                            } else {
                                "No response".into()
                            }),
                        );
                        row("Found by", h.found_by.map(|f| f.to_string()));
                        row("DNS name", h.hostname.clone());
                        row("NetBIOS name", h.netbios_name.clone());
                        row("Workgroup", h.workgroup.clone());
                        row("Logged-in user", h.netbios_user.clone());
                        row("MAC address", h.mac.map(|m| m.to_string()));
                        row("Vendor", h.vendor.clone());
                        row("Response time", h.rtt_ms.map(|r| format!("{r:.2} ms")));
                        row("TTL", h.ttl.map(|t| t.to_string()));
                        row("OS hint", h.os_hint.clone());
                        row("Web title", h.http_title.clone());
                        row("Web server", h.http_server.clone());
                        row(
                            "Last seen",
                            h.last_seen
                                .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string()),
                        );
                    });
                if !h.open_ports.is_empty() {
                    ui.separator();
                    ui.strong("Open ports");
                    egui::Grid::new("ports-grid")
                        .num_columns(3)
                        .striped(true)
                        .show(ui, |ui| {
                            for p in &h.open_ports {
                                ui.monospace(p.port.to_string());
                                ui.label(&p.service);
                                ui.label(RichText::new(p.banner.as_deref().unwrap_or("")).weak());
                                ui.end_row();
                            }
                        });
                }
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    if let Some(a) = host_actions(ui, &h, false) {
                        action = Some(a);
                    }
                });
            });
        if !open {
            self.details = None;
        }
        action
    }

    fn wol_window(&mut self, ctx: &egui::Context) {
        let Some(mut text) = self.wol_input.take() else {
            return;
        };
        let mut open = true;
        let mut send = None;
        egui::Window::new("Wake-on-LAN")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label("MAC address of the computer to wake:");
                let r =
                    ui.add(egui::TextEdit::singleline(&mut text).hint_text("00:11:22:33:44:55"));
                let parsed = text.parse::<Mac>();
                if !text.is_empty() && parsed.is_err() {
                    ui.colored_label(ui.visuals().error_fg_color, "Not a valid MAC address");
                }
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if (ui
                    .add_enabled(parsed.is_ok(), egui::Button::new("Send magic packet"))
                    .clicked()
                    || enter)
                    && parsed.is_ok()
                {
                    send = parsed.ok();
                }
            });
        if let Some(mac) = send {
            self.wake(mac);
        } else if open {
            self.wol_input = Some(text);
        }
    }

    fn about_window(&mut self, ctx: &egui::Context) {
        egui::Window::new("About LanScope")
            .open(&mut self.show_about)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.heading(format!("LanScope {}", env!("CARGO_PKG_VERSION")));
                ui.label("A free and open-source network scanner, written in Rust.");
                ui.label("Licensed under the GNU GPL v3 or later.");
                ui.add_space(6.0);
                ui.label("Vendor names come from the IEEE OUI registry.");
                ui.hyperlink(env!("CARGO_PKG_REPOSITORY"));
            });
    }

    fn apply(&mut self, ctx: &egui::Context, action: Action) {
        match action {
            Action::Select(ip) => self.selected = Some(ip),
            Action::Details(ip) => {
                self.selected = Some(ip);
                self.details = Some(ip);
            }
            Action::Rescan(ip) => self.rescan(ctx, ip),
            Action::Wake(mac) => self.wake(mac),
            Action::Launch(Err(e)) => self.message = Some((format!("Could not open: {e}"), true)),
            Action::Launch(Ok(())) => {}
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.pump_events();
        if self.scanning() {
            ctx.request_repaint_after(std::time::Duration::from_millis(150));
        }

        // Global shortcuts.
        let (esc, copy) = ctx.input(|i| {
            (
                i.key_pressed(egui::Key::Escape),
                i.modifiers.command && i.key_pressed(egui::Key::C),
            )
        });
        if esc && self.scanning() {
            self.stop();
        }
        if copy && ctx.memory(|m| m.focused().is_none()) {
            if let Some(ip) = self.selected {
                ctx.copy_text(ip.to_string());
            }
        }

        egui::Panel::top("menu").show(ui, |ui| self.menu_bar(ui));
        egui::Panel::top("toolbar").show(ui, |ui| self.toolbar(ui));
        egui::Panel::bottom("status")
            .exact_size(28.0)
            .show(ui, |ui| self.status_bar(ui));

        let mut actions = Vec::new();
        egui::CentralPanel::default().show(ui, |ui| {
            if let Some(a) = self.results_table(ui) {
                actions.push(a);
            }
        });

        self.options_window(&ctx);
        if let Some(a) = self.details_window(&ctx) {
            actions.push(a);
        }
        self.wol_window(&ctx);
        self.about_window(&ctx);

        for a in actions {
            self.apply(&ctx, a);
        }
    }

    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        eframe::set_value(storage, SETTINGS_KEY, &self.settings);
    }

    fn on_exit(&mut self) {
        self.stop();
    }
}

/// Right-click menu for a row.
fn host_menu(ui: &mut egui::Ui, h: &Host) -> Option<Action> {
    let mut action = None;
    if ui.button("Details…").clicked() {
        action = Some(Action::Details(h.ip));
        ui.close();
    }
    ui.separator();
    ui.menu_button("Copy", |ui| {
        let mut copy = |label: &str, text: Option<String>| {
            if let Some(t) = text {
                if ui.button(label).clicked() {
                    ui.ctx().copy_text(t);
                    ui.close();
                }
            }
        };
        copy("IP address", Some(h.ip.to_string()));
        copy("Host name", h.display_name().map(str::to_string));
        copy("MAC address", h.mac.map(|m| m.to_string()));
        copy(
            "Whole row",
            Some(
                [
                    h.ip.to_string(),
                    h.display_name().unwrap_or("").into(),
                    h.mac.map(|m| m.to_string()).unwrap_or_default(),
                    h.vendor.clone().unwrap_or_default(),
                    h.ports_string(),
                ]
                .join("\t"),
            ),
        );
    });
    ui.separator();
    if let Some(a) = host_actions(ui, h, true) {
        action = Some(a);
    }
    action
}

/// "Open in…" actions shared by the context menu and the details window.
fn host_actions(ui: &mut egui::Ui, h: &Host, in_menu: bool) -> Option<Action> {
    let mut action = None;
    let mut item = |ui: &mut egui::Ui, label: &str, f: &dyn Fn() -> std::io::Result<()>| {
        if ui.button(label).clicked() {
            action = Some(Action::Launch(f().map_err(|e| e.to_string())));
            if in_menu {
                ui.close();
            }
        }
    };
    let ip = h.ip;
    let web_ports: Vec<u16> = h
        .open_ports
        .iter()
        .map(|p| p.port)
        .filter(|p| lanscope_core::probe::is_http_port(*p) || matches!(p, 443 | 8443))
        .collect();
    if web_ports.is_empty() {
        item(ui, "Open in browser", &|| launch::web(ip, 80));
    }
    for p in web_ports {
        item(ui, &format!("Open web page (port {p})"), &|| {
            launch::web(ip, p)
        });
    }
    if h.has_port(22) {
        item(ui, "SSH", &|| launch::ssh(ip));
    }
    if h.has_port(445) || h.has_port(139) || h.shares_files {
        item(ui, "Browse shared folders", &|| launch::shares(ip));
    }
    if h.has_port(3389) {
        item(ui, "Remote Desktop", &|| launch::remote_desktop(ip));
    }
    if h.open_ports.iter().any(|p| (5900..=5909).contains(&p.port)) {
        item(ui, "VNC", &|| launch::vnc(ip));
    }
    if let Some(mac) = h.mac {
        if !h.is_self && ui.button("Wake-on-LAN").clicked() {
            action = Some(Action::Wake(mac));
            if in_menu {
                ui.close();
            }
        }
    }
    if ui.button("Rescan this host").clicked() {
        action = Some(Action::Rescan(ip));
        if in_menu {
            ui.close();
        }
    }
    action
}

fn apply_theme(ctx: &egui::Context, theme: ThemeChoice) {
    ctx.set_theme(match theme {
        ThemeChoice::System => egui::ThemePreference::System,
        ThemeChoice::Light => egui::ThemePreference::Light,
        ThemeChoice::Dark => egui::ThemePreference::Dark,
    });
}

fn search_text(h: &Host) -> String {
    let mut s = format!(
        "{} {} {} {} {} {} {} {} {}",
        h.ip,
        h.hostname.as_deref().unwrap_or(""),
        h.netbios_name.as_deref().unwrap_or(""),
        h.workgroup.as_deref().unwrap_or(""),
        h.mac.map(|m| m.to_string()).unwrap_or_default(),
        h.vendor.as_deref().unwrap_or(""),
        h.os_hint.as_deref().unwrap_or(""),
        h.http_title.as_deref().unwrap_or(""),
        h.ports_string(),
    );
    s.make_ascii_lowercase();
    s
}

fn cmp_opt_str(a: Option<&str>, b: Option<&str>) -> Ordering {
    match (a, b) {
        (Some(a), Some(b)) => a.to_lowercase().cmp(&b.to_lowercase()),
        (Some(_), None) => Ordering::Less, // blanks sort last
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

fn compare(a: &Host, b: &Host, col: Col) -> Ordering {
    let primary = match col {
        Col::Ip => a.ip.cmp(&b.ip),
        Col::Name => cmp_opt_str(a.display_name(), b.display_name()),
        Col::Mac => a.mac.cmp(&b.mac),
        Col::Vendor => cmp_opt_str(a.vendor.as_deref(), b.vendor.as_deref()),
        Col::Workgroup => cmp_opt_str(a.workgroup.as_deref(), b.workgroup.as_deref()),
        Col::Rtt => a
            .rtt_ms
            .unwrap_or(f64::MAX)
            .partial_cmp(&b.rtt_ms.unwrap_or(f64::MAX))
            .unwrap_or(Ordering::Equal),
        Col::Via => a
            .found_by
            .map(|f| f.to_string())
            .cmp(&b.found_by.map(|f| f.to_string())),
        Col::Os => cmp_opt_str(a.os_hint.as_deref(), b.os_hint.as_deref()),
        Col::Ports => b.open_ports.len().cmp(&a.open_ports.len()),
        Col::Web => cmp_opt_str(
            a.http_title.as_deref().or(a.http_server.as_deref()),
            b.http_title.as_deref().or(b.http_server.as_deref()),
        ),
    };
    primary.then_with(|| a.ip.cmp(&b.ip))
}
