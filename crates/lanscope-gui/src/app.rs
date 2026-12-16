//! The main window.

use crate::launch;
use crate::tools::{self, Tool};
use chrono::{DateTime, Local};
use eframe::egui::{self, Color32, RichText, Sense};
use egui_extras::{Column, TableBuilder};
use lanscope_core::iface::{self, LocalNetwork};
use lanscope_core::shares::ShareKind;
use lanscope_core::{
    export, inventory, ports, snmp, targets, wol, CancellationToken, Host, Inventory, Mac, Phase,
    ScanEvent, ScanOptions, Scanner, Summary,
};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

const SETTINGS_KEY: &str = "lanscope.settings";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
enum ThemeChoice {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
enum Col {
    Ip,
    Name,
    Mac,
    Vendor,
    Device,
    Workgroup,
    Rtt,
    Via,
    Os,
    Ports,
    Shares,
    Web,
    Comment,
    FirstSeen,
}

impl Col {
    const ALL: [Col; 14] = [
        Col::Ip,
        Col::Name,
        Col::Mac,
        Col::Vendor,
        Col::Device,
        Col::Workgroup,
        Col::Rtt,
        Col::Via,
        Col::Os,
        Col::Ports,
        Col::Shares,
        Col::Web,
        Col::Comment,
        Col::FirstSeen,
    ];

    fn title(self) -> &'static str {
        match self {
            Col::Ip => "IP address",
            Col::Name => "Name",
            Col::Mac => "MAC address",
            Col::Vendor => "Vendor",
            Col::Device => "Device",
            Col::Workgroup => "Workgroup",
            Col::Rtt => "Response",
            Col::Via => "Via",
            Col::Os => "OS",
            Col::Ports => "Open ports",
            Col::Shares => "Shares",
            Col::Web => "Web page",
            Col::Comment => "Comment",
            Col::FirstSeen => "First seen",
        }
    }

    fn width(self) -> f32 {
        match self {
            Col::Ip => 130.0,
            Col::Name => 170.0,
            Col::Mac => 135.0,
            Col::Vendor => 130.0,
            Col::Device => 160.0,
            Col::Workgroup => 90.0,
            Col::Rtt => 66.0,
            Col::Via => 42.0,
            Col::Os => 100.0,
            Col::Ports => 140.0,
            Col::Shares => 120.0,
            Col::Web => 180.0,
            Col::Comment => 140.0,
            Col::FirstSeen => 110.0,
        }
    }
}

fn default_hidden() -> Vec<Col> {
    vec![Col::Workgroup, Col::Via, Col::Comment, Col::FirstSeen]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
struct Settings {
    range: String,
    ports: String,
    opts: ScanOptions,
    theme: ThemeChoice,
    show_dead: bool,
    hidden_columns: Vec<Col>,
    tools: Vec<Tool>,
    repeat: bool,
    repeat_minutes: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            range: iface::default_range().unwrap_or_else(|| "192.168.1.0/24".into()),
            ports: "default".into(),
            opts: ScanOptions::default(),
            theme: ThemeChoice::System,
            show_dead: false,
            hidden_columns: default_hidden(),
            tools: tools::defaults(),
            repeat: false,
            repeat_minutes: 10,
        }
    }
}

/// Things the user asked for from inside tables and menus, applied after drawing.
enum Action {
    Select(IpAddr),
    Details(IpAddr),
    Rescan(IpAddr),
    Wake(Mac),
    Launch(Result<(), String>),
}

/// Text being edited in the details window.
struct LabelEdit {
    ip: IpAddr,
    name: String,
    comment: String,
}

pub struct App {
    rt: tokio::runtime::Runtime,
    settings: Settings,
    networks: Vec<LocalNetwork>,
    inventory: Inventory,

    hosts: Vec<Host>,
    index: HashMap<IpAddr, usize>,

    rx: Option<mpsc::Receiver<ScanEvent>>,
    cancel: Option<CancellationToken>,
    phase: Phase,
    progress: (usize, usize),
    started: Option<Instant>,
    scan_started_at: DateTime<Local>,
    full_scan: bool,
    next_scan: Option<Instant>,
    last_summary: Option<Summary>,

    message: Option<(String, bool)>, // (text, is_error)
    warnings: Vec<String>,
    filter: String,
    only_with_ports: bool,
    only_new: bool,
    sort: (Col, bool),
    selected: Option<IpAddr>,
    details: Option<IpAddr>,
    label_edit: Option<LabelEdit>,
    show_options: bool,
    show_about: bool,
    show_tools: bool,
    show_devices: bool,
    device_filter: String,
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
            inventory: Inventory::load_default(),
            hosts: Vec::new(),
            index: HashMap::new(),
            rx: None,
            cancel: None,
            phase: Phase::Discovery,
            progress: (0, 0),
            started: None,
            scan_started_at: Local::now(),
            full_scan: false,
            next_scan: None,
            last_summary: None,
            message: None,
            warnings: Vec::new(),
            filter: String::new(),
            only_with_ports: false,
            only_new: false,
            sort: (Col::Ip, true),
            selected: None,
            details: None,
            label_edit: None,
            show_options: false,
            show_about: false,
            show_tools: false,
            show_devices: false,
            device_filter: String::new(),
            wol_input: None,
        }
    }

    fn scanning(&self) -> bool {
        self.rx.is_some()
    }

    fn visible_columns(&self) -> Vec<Col> {
        Col::ALL
            .into_iter()
            .filter(|c| *c == Col::Ip || !self.settings.hidden_columns.contains(c))
            .collect()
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
        self.label_edit = None;
        self.warnings.clear();
        self.full_scan = true;
        self.start(ctx, ips);
    }

    fn rescan(&mut self, ctx: &egui::Context, ip: IpAddr) {
        if !self.scanning() {
            self.full_scan = false;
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
        self.scan_started_at = Local::now();
        self.next_scan = None;
        self.message = None;
    }

    fn stop(&mut self) {
        if let Some(c) = &self.cancel {
            c.cancel();
        }
        self.next_scan = None;
    }

    fn upsert(&mut self, h: Host) {
        match self.index.get(&h.ip) {
            Some(&i) => self.hosts[i] = h,
            None => {
                self.index.insert(h.ip, self.hosts.len());
                self.hosts.push(h);
            }
        }
    }

    fn pump_events(&mut self) {
        let Some(rx) = &self.rx else { return };
        let mut finished = None;
        let mut incoming = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            match ev {
                ScanEvent::Started { total } => self.progress = (0, total),
                ScanEvent::Progress { phase, done, total } => {
                    self.phase = phase;
                    self.progress = (done, total);
                }
                ScanEvent::Host(h) => incoming.push(*h),
                ScanEvent::Warning(w) => {
                    if !self.warnings.contains(&w) {
                        self.warnings.push(w);
                    }
                }
                ScanEvent::Finished(s) => finished = Some(s),
            }
        }
        for mut h in incoming {
            // The inventory still holds the state from before this scan, so
            // `is_new` means "never seen in an earlier scan".
            self.inventory.annotate(&mut h);
            self.upsert(h);
        }
        if let Some(summary) = finished {
            self.finish_scan(summary);
        }
    }

    fn finish_scan(&mut self, summary: Summary) {
        self.rx = None;
        self.cancel = None;
        let since = self.scan_started_at;
        let scanned: Vec<Host> = self
            .hosts
            .iter()
            .filter(|h| h.alive && h.last_seen.is_some_and(|t| t >= since))
            .cloned()
            .collect();
        self.inventory.record(&scanned);
        if let Err(e) = self.inventory.save() {
            self.warnings
                .push(format!("Could not save the device list: {e}"));
        }
        let new = scanned.iter().filter(|h| h.is_new).count();
        if new > 0 {
            self.message = Some((
                format!("{new} new device(s) found since the last scan — highlighted below"),
                false,
            ));
        }
        if self.full_scan && self.settings.repeat && !summary.cancelled {
            let mins = self.settings.repeat_minutes.max(1) as u64;
            self.next_scan = Some(Instant::now() + Duration::from_secs(mins * 60));
        }
        self.last_summary = Some(summary);
    }

    // ── Files / WoL / labels ────────────────────────────────────────────────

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

    fn open_results(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("LanScope JSON results", &["json"])
            .pick_file()
        else {
            return;
        };
        let loaded = std::fs::read(&path)
            .map_err(|e| e.to_string())
            .and_then(|b| serde_json::from_slice::<Vec<Host>>(&b).map_err(|e| e.to_string()));
        match loaded {
            Ok(hosts) => {
                self.stop();
                self.hosts.clear();
                self.index.clear();
                self.selected = None;
                self.details = None;
                let n = hosts.len();
                for mut h in hosts {
                    h.is_new = false;
                    self.upsert(h);
                }
                self.last_summary = None;
                self.message = Some((format!("Loaded {n} hosts from {}", path.display()), false));
            }
            Err(e) => {
                self.message = Some((format!("Could not open {}: {e}", path.display()), true))
            }
        }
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

    fn save_label(&mut self, ip: IpAddr, name: String, comment: String) {
        let Some(&i) = self.index.get(&ip) else {
            return;
        };
        let opt = |s: String| Some(s.trim().to_string()).filter(|s| !s.is_empty());
        let host = self.hosts[i].clone();
        self.inventory
            .set_label(&host, opt(name.clone()), opt(comment.clone()));
        self.hosts[i].alias = opt(name);
        self.hosts[i].comment = opt(comment);
        self.message = Some(match self.inventory.save() {
            Ok(()) => (format!("Saved the label for {ip}"), false),
            Err(e) => (format!("Could not save the device list: {e}"), true),
        });
    }

    // ── UI pieces ───────────────────────────────────────────────────────────

    fn menu_bar(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button("File", |ui| {
                if ui.button("Open results…").clicked() {
                    ui.close();
                    self.open_results();
                }
                ui.separator();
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
                ui.horizontal(|ui| {
                    if ui
                        .checkbox(&mut self.settings.repeat, "Repeat every")
                        .changed()
                        && !self.settings.repeat
                    {
                        self.next_scan = None;
                    }
                    ui.add(
                        egui::DragValue::new(&mut self.settings.repeat_minutes)
                            .range(1..=1440)
                            .suffix(" min"),
                    );
                });
                ui.separator();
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
                ui.checkbox(&mut self.only_new, "Only new devices");
                ui.separator();
                ui.menu_button("Columns", |ui| {
                    for col in Col::ALL.into_iter().skip(1) {
                        let mut shown = !self.settings.hidden_columns.contains(&col);
                        if ui.checkbox(&mut shown, col.title()).changed() {
                            if shown {
                                self.settings.hidden_columns.retain(|c| *c != col);
                            } else {
                                self.settings.hidden_columns.push(col);
                            }
                        }
                    }
                    ui.separator();
                    if ui.button("Reset columns").clicked() {
                        self.settings.hidden_columns = default_hidden();
                    }
                });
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
            ui.menu_button("Tools", |ui| {
                if ui.button("Known devices…").clicked() {
                    ui.close();
                    self.show_devices = true;
                }
                if ui.button("Wake-on-LAN…").clicked() {
                    ui.close();
                    self.wol_input = Some(String::new());
                }
                ui.separator();
                if ui.button("Custom tools…").clicked() {
                    ui.close();
                    self.show_tools = true;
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
                    .desired_width(240.0),
            );
            if range.lost_focus()
                && ui.input(|i| i.key_pressed(egui::Key::Enter))
                && !self.scanning()
            {
                self.start_full_scan(&ctx);
            }

            egui::ComboBox::from_id_salt("networks")
                .selected_text("Detected networks")
                .width(160.0)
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
                    .desired_width(130.0),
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
                        .desired_width(170.0),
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
            if let Some(next) = self.next_scan {
                let left = next.saturating_duration_since(Instant::now()).as_secs();
                ui.separator();
                ui.label(format!("Next scan in {}:{:02}", left / 60, left % 60));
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
            .filter(|(_, h)| !self.only_new || h.is_new)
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
        let cols = self.visible_columns();
        let hosts = &self.hosts;
        let tools = &self.settings.tools;
        let selected = self.selected;
        let sort = self.sort;
        let style = CellStyle {
            green: Color32::from_rgb(52, 168, 83),
            grey: ui.visuals().weak_text_color(),
            new_bg: Color32::from_rgb(230, 160, 20),
        };

        // Non-selectable labels let clicks reach the row (select / double-click / menu).
        ui.style_mut().interaction.selectable_labels = false;
        // Wide column sets scroll sideways instead of pushing columns off-screen.
        egui::ScrollArea::horizontal().show(ui, |ui| {
            let mut builder = TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .sense(Sense::click())
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
            for (i, col) in cols.iter().enumerate() {
                builder = builder.column(if i + 1 == cols.len() {
                    Column::remainder().at_least(col.width()).clip(true)
                } else {
                    Column::initial(col.width()).at_least(36.0).clip(true)
                });
            }
            builder
                .header(row_h + 2.0, |mut header| {
                    for col in &cols {
                        header.col(|ui| {
                            let arrow = match sort {
                                (c, true) if c == *col => " ▲",
                                (c, false) if c == *col => " ▼",
                                _ => "",
                            };
                            let btn = egui::Button::new(
                                RichText::new(format!("{}{arrow}", col.title())).strong(),
                            )
                            .frame(false);
                            if ui.add(btn).clicked() {
                                sort_click = Some(*col);
                            }
                        });
                    }
                })
                .body(|body| {
                    body.rows(row_h, rows.len(), |mut row| {
                        let h = &hosts[rows[row.index()]];
                        row.set_selected(selected == Some(h.ip));
                        for col in &cols {
                            row.col(|ui| draw_cell(ui, *col, h, &style));
                        }
                        let resp = row.response();
                        if resp.clicked() {
                            action = Some(Action::Select(h.ip));
                        }
                        if resp.double_clicked() {
                            action = Some(Action::Details(h.ip));
                        }
                        resp.context_menu(|ui| {
                            if let Some(a) = host_menu(ui, h, tools) {
                                action = Some(a);
                            }
                        });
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
                ui.heading("Names and services");
                ui.checkbox(&mut o.resolve_hostnames, "Host names (DNS)");
                ui.checkbox(&mut o.netbios, "NetBIOS names, workgroup and user");
                ui.checkbox(&mut o.mdns, "Bonjour / mDNS names");
                ui.checkbox(&mut o.shares, "Shared folders (SMB)");
                ui.checkbox(&mut o.http_titles, "Web page titles and HTTPS certificates");
                ui.checkbox(&mut o.banners, "Service banners (SSH, FTP, SMTP…)");
                ui.separator();
                ui.heading("Device identification");
                ui.checkbox(&mut o.upnp, "UPnP / SSDP (TVs, media servers, routers…)");
                ui.horizontal(|ui| {
                    ui.checkbox(&mut o.snmp, "SNMP, community");
                    ui.add_enabled(
                        o.snmp,
                        egui::TextEdit::singleline(&mut o.snmp_community).desired_width(110.0),
                    );
                });
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("Restore defaults").clicked() {
                        *o = ScanOptions::default();
                        self.settings.ports = "default".into();
                    }
                    if ui
                        .button("Fast mode")
                        .on_hover_text("Discovery only: no ports, names beyond DNS, or web")
                        .clicked()
                    {
                        self.settings.ports.clear();
                        o.netbios = false;
                        o.http_titles = false;
                        o.banners = false;
                        o.mdns = false;
                        o.snmp = false;
                        o.upnp = false;
                        o.shares = false;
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
        if self.label_edit.as_ref().map(|e| e.ip) != Some(ip) {
            self.label_edit = Some(LabelEdit {
                ip,
                name: h.alias.clone().unwrap_or_default(),
                comment: h.comment.clone().unwrap_or_default(),
            });
        }
        let mut open = true;
        let mut action = None;
        let mut save = None;
        let tools = self.settings.tools.clone();
        egui::Window::new(format!("Host {ip}"))
            .id(egui::Id::unique("lanscope-details-window"))
            .open(&mut open)
            .default_width(460.0)
            .default_height(560.0)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    if let Some(edit) = self.label_edit.as_mut() {
                        egui::Grid::new("label-grid").num_columns(2).show(ui, |ui| {
                            ui.label(RichText::new("Your name").strong());
                            ui.add(
                                egui::TextEdit::singleline(&mut edit.name)
                                    .hint_text(h.found_name().unwrap_or("e.g. Living room TV"))
                                    .desired_width(260.0),
                            );
                            ui.end_row();
                            ui.label(RichText::new("Comment").strong());
                            ui.add(
                                egui::TextEdit::singleline(&mut edit.comment).desired_width(260.0),
                            );
                            ui.end_row();
                        });
                        let changed = edit.name != h.alias.clone().unwrap_or_default()
                            || edit.comment != h.comment.clone().unwrap_or_default();
                        if ui
                            .add_enabled(changed, egui::Button::new("Save label"))
                            .on_hover_text("Remembered by MAC address across scans")
                            .clicked()
                        {
                            save = Some((edit.name.clone(), edit.comment.clone()));
                        }
                        ui.separator();
                    }

                    let rows: Vec<(&str, Option<String>)> = vec![
                        (
                            "Status",
                            Some(match (h.alive, h.is_new) {
                                (true, true) => "Up — new device".into(),
                                (true, false) => "Up".into(),
                                (false, _) => "No response".into(),
                            }),
                        ),
                        ("Found by", h.found_by.map(|f| f.to_string())),
                        ("DNS name", h.hostname.clone()),
                        ("NetBIOS name", h.netbios_name.clone()),
                        ("Workgroup", h.workgroup.clone()),
                        ("Logged-in user", h.netbios_user.clone()),
                        ("Bonjour name", h.mdns_name.clone()),
                        ("MAC address", h.mac.map(|m| m.to_string())),
                        ("Vendor", h.vendor.clone()),
                        ("Device", h.device()),
                        (
                            "UPnP type",
                            h.upnp.as_ref().and_then(|u| u.device_type.clone()),
                        ),
                        ("SNMP name", h.snmp.as_ref().and_then(|s| s.name.clone())),
                        (
                            "SNMP description",
                            h.snmp.as_ref().and_then(|s| s.description.clone()),
                        ),
                        (
                            "SNMP location",
                            h.snmp.as_ref().and_then(|s| s.location.clone()),
                        ),
                        (
                            "SNMP contact",
                            h.snmp.as_ref().and_then(|s| s.contact.clone()),
                        ),
                        (
                            "Uptime",
                            h.snmp
                                .as_ref()
                                .and_then(|s| s.uptime_secs)
                                .map(snmp::format_uptime),
                        ),
                        ("Response time", h.rtt_ms.map(|r| format!("{r:.2} ms"))),
                        ("TTL", h.ttl.map(|t| t.to_string())),
                        ("OS hint", h.os_hint.clone()),
                        ("Web title", h.http_title.clone()),
                        ("Web server", h.http_server.clone()),
                        (
                            "TLS certificate",
                            h.tls.as_ref().map(|c| {
                                let mut s = c.subject.clone().unwrap_or_default();
                                if c.self_signed {
                                    s.push_str(" (self-signed)");
                                } else if let Some(i) = &c.issuer {
                                    s.push_str(&format!(" — issued by {i}"));
                                }
                                if let Some(x) = &c.expires {
                                    s.push_str(&format!(", expires {x}"));
                                }
                                s
                            }),
                        ),
                        (
                            "Certificate names",
                            h.tls.as_ref().map(|c| c.dns_names.join(", ")),
                        ),
                        (
                            "First seen",
                            h.first_seen.map(|t| t.format("%Y-%m-%d %H:%M").to_string()),
                        ),
                        (
                            "Last seen",
                            h.last_seen
                                .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string()),
                        ),
                    ];
                    ui.style_mut().interaction.selectable_labels = true;
                    egui::Grid::new("host-grid")
                        .num_columns(2)
                        .striped(true)
                        .show(ui, |ui| {
                            for (k, v) in rows {
                                if let Some(v) = v.filter(|v| !v.is_empty()) {
                                    ui.label(RichText::new(k).strong());
                                    ui.add(egui::Label::new(v).wrap());
                                    ui.end_row();
                                }
                            }
                        });
                    if !h.shares.is_empty() {
                        ui.separator();
                        ui.strong("Shared folders");
                        egui::Grid::new("shares-grid")
                            .num_columns(3)
                            .striped(true)
                            .show(ui, |ui| {
                                for s in &h.shares {
                                    let label = match s.kind {
                                        ShareKind::Printer => format!("🖨 {}", s.name),
                                        _ => format!("📁 {}", s.name),
                                    };
                                    if ui.link(label).clicked() {
                                        action = Some(Action::Launch(
                                            launch::share(ip, &s.name).map_err(|e| e.to_string()),
                                        ));
                                    }
                                    ui.label(
                                        RichText::new(s.comment.as_deref().unwrap_or("")).weak(),
                                    );
                                    ui.end_row();
                                }
                            });
                    }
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
                                    ui.label(
                                        RichText::new(p.banner.as_deref().unwrap_or("")).weak(),
                                    );
                                    ui.end_row();
                                }
                            });
                    }
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        if let Some(a) = host_actions(ui, &h, false) {
                            action = Some(a);
                        }
                        for t in &tools {
                            if ui.button(&t.name).clicked() {
                                action = Some(Action::Launch(
                                    tools::run(t, &h).map_err(|e| e.to_string()),
                                ));
                            }
                        }
                    });
                });
            });
        if let Some((name, comment)) = save {
            self.save_label(ip, name, comment);
        }
        if !open {
            self.details = None;
            self.label_edit = None;
        }
        action
    }

    fn tools_window(&mut self, ctx: &egui::Context) {
        let mut open = self.show_tools;
        egui::Window::new("Custom tools")
            .open(&mut open)
            .default_width(560.0)
            .show(ctx, |ui| {
                ui.label(
                    "Programs to run on a host from its right-click menu. Placeholders: \
                     {ip}, {host}, {mac}. Use \"double quotes\" around paths with spaces.",
                );
                ui.add_space(4.0);
                let mut remove = None;
                egui::Grid::new("tools-grid")
                    .num_columns(3)
                    .striped(true)
                    .show(ui, |ui| {
                        ui.strong("Name");
                        ui.strong("Command");
                        ui.label("");
                        ui.end_row();
                        for (i, t) in self.settings.tools.iter_mut().enumerate() {
                            ui.add(egui::TextEdit::singleline(&mut t.name).desired_width(140.0));
                            ui.add(
                                egui::TextEdit::singleline(&mut t.command)
                                    .desired_width(320.0)
                                    .code_editor(),
                            );
                            if ui.button("🗑").on_hover_text("Remove").clicked() {
                                remove = Some(i);
                            }
                            ui.end_row();
                        }
                    });
                if let Some(i) = remove {
                    self.settings.tools.remove(i);
                }
                ui.horizontal(|ui| {
                    if ui.button("➕ Add tool").clicked() {
                        self.settings.tools.push(Tool {
                            name: "New tool".into(),
                            command: if cfg!(windows) {
                                r#""C:\Program Files\PuTTY\putty.exe" -ssh {ip}"#.into()
                            } else {
                                "ssh {host}".into()
                            },
                        });
                    }
                    if ui.button("Restore defaults").clicked() {
                        self.settings.tools = tools::defaults();
                    }
                });
            });
        self.show_tools = open;
    }

    fn devices_window(&mut self, ctx: &egui::Context) {
        let mut open = self.show_devices;
        let mut forget = None;
        let mut changed = false;
        egui::Window::new("Known devices")
            .open(&mut open)
            .default_width(980.0)
            .default_height(460.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(format!("{} devices remembered", self.inventory.len()));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.device_filter)
                            .hint_text("🔍 Filter")
                            .desired_width(180.0),
                    );
                    if let Some(p) = self.inventory.path() {
                        ui.label(RichText::new(p.display().to_string()).weak().small());
                    }
                });
                ui.separator();
                let needle = self.device_filter.to_lowercase();
                let mut devices: Vec<inventory::KnownDevice> = self
                    .inventory
                    .devices()
                    .filter(|d| {
                        needle.is_empty()
                            || format!(
                                "{} {} {} {} {} {}",
                                d.name.as_deref().unwrap_or(""),
                                d.seen_as.as_deref().unwrap_or(""),
                                d.mac.map(|m| m.to_string()).unwrap_or_default(),
                                d.last_ip.map(|i| i.to_string()).unwrap_or_default(),
                                d.vendor.as_deref().unwrap_or(""),
                                d.comment.as_deref().unwrap_or("")
                            )
                            .to_lowercase()
                            .contains(&needle)
                    })
                    .cloned()
                    .collect();
                devices.sort_by_key(|d| std::cmp::Reverse(d.last_seen));
                egui::ScrollArea::both().show(ui, |ui| {
                    egui::Grid::new("devices-grid")
                        .num_columns(8)
                        .striped(true)
                        .show(ui, |ui| {
                            for h in [
                                "Your name",
                                "Seen as",
                                "MAC",
                                "Vendor",
                                "Last IP",
                                "Last seen",
                                "Comment",
                                "",
                            ] {
                                ui.strong(h);
                            }
                            ui.end_row();
                            for d in devices {
                                let mut name = d.name.clone().unwrap_or_default();
                                let mut comment = d.comment.clone().unwrap_or_default();
                                let r1 = ui.add_sized(
                                    [140.0, 20.0],
                                    egui::TextEdit::singleline(&mut name),
                                );
                                ui.label(d.seen_as.as_deref().unwrap_or(""));
                                ui.monospace(d.mac.map(|m| m.to_string()).unwrap_or_default());
                                ui.label(
                                    d.vendor
                                        .as_deref()
                                        .unwrap_or("")
                                        .chars()
                                        .take(26)
                                        .collect::<String>(),
                                );
                                ui.monospace(d.last_ip.map(|i| i.to_string()).unwrap_or_default());
                                ui.label(d.last_seen.format("%Y-%m-%d %H:%M").to_string());
                                let r2 = ui.add_sized(
                                    [170.0, 20.0],
                                    egui::TextEdit::singleline(&mut comment),
                                );
                                if ui.button("Forget").clicked() {
                                    forget = Some(d.key.clone());
                                }
                                ui.end_row();
                                if r1.changed() || r2.changed() {
                                    self.inventory.update(
                                        &d.key,
                                        Some(name.clone()),
                                        Some(comment.clone()),
                                    );
                                }
                                if r1.lost_focus() || r2.lost_focus() {
                                    changed = true;
                                }
                            }
                        });
                });
            });
        if let Some(key) = forget {
            self.inventory.forget(&key);
            changed = true;
        }
        if changed {
            if let Err(e) = self.inventory.save() {
                self.message = Some((format!("Could not save the device list: {e}"), true));
            }
            // Refresh labels on the current results.
            for h in self.hosts.iter_mut() {
                let key = inventory::host_key(h);
                let known = self.inventory.get(&key);
                h.alias = known.and_then(|d| d.name.clone());
                h.comment = known.and_then(|d| d.comment.clone());
            }
            self.label_edit = None;
        }
        self.show_devices = open;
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
            ctx.request_repaint_after(Duration::from_millis(150));
        }
        if let Some(next) = self.next_scan {
            if Instant::now() >= next && !self.scanning() {
                self.start_full_scan(&ctx);
            } else {
                ctx.request_repaint_after(Duration::from_secs(1));
            }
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
        self.tools_window(&ctx);
        self.devices_window(&ctx);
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

struct CellStyle {
    green: Color32,
    grey: Color32,
    new_bg: Color32,
}

fn draw_cell(ui: &mut egui::Ui, col: Col, h: &Host, s: &CellStyle) {
    let text = |ui: &mut egui::Ui, t: &str| {
        ui.label(t);
    };
    match col {
        Col::Ip => {
            let dot = if h.alive { s.green } else { s.grey };
            ui.label(RichText::new("●").color(dot));
            ui.label(RichText::new(h.ip.to_string()).monospace());
        }
        Col::Name => {
            if h.is_new {
                ui.label(
                    RichText::new(" NEW ")
                        .small()
                        .strong()
                        .color(Color32::BLACK)
                        .background_color(s.new_bg),
                )
                .on_hover_text("Not seen in any earlier scan");
            }
            let mut name = h.display_name().unwrap_or("").to_string();
            if h.is_self {
                name.push_str("  (this computer)");
            } else if h.is_gateway {
                name.push_str("  (gateway)");
            }
            let mut label = RichText::new(name.trim());
            if h.alias.is_some() {
                label = label.strong();
            }
            ui.label(label);
        }
        Col::Mac => {
            if let Some(m) = h.mac {
                ui.label(RichText::new(m.to_string()).monospace());
            }
        }
        Col::Vendor => text(ui, h.vendor.as_deref().unwrap_or("")),
        Col::Device => text(ui, &h.device().unwrap_or_default()),
        Col::Workgroup => text(ui, h.workgroup.as_deref().unwrap_or("")),
        Col::Rtt => {
            if let Some(r) = h.rtt_ms {
                text(
                    ui,
                    &if r < 1.0 {
                        "<1 ms".to_string()
                    } else {
                        format!("{r:.0} ms")
                    },
                );
            }
        }
        Col::Via => {
            ui.label(RichText::new(h.found_by.map(|f| f.to_string()).unwrap_or_default()).weak());
        }
        Col::Os => text(ui, h.os_hint.as_deref().unwrap_or("")),
        Col::Ports => text(ui, &h.ports_string()),
        Col::Shares => text(ui, &h.shares_string()),
        Col::Web => text(
            ui,
            h.http_title
                .as_deref()
                .or(h.http_server.as_deref())
                .or(h.tls.as_ref().and_then(|c| c.subject.as_deref()))
                .unwrap_or(""),
        ),
        Col::Comment => text(ui, h.comment.as_deref().unwrap_or("")),
        Col::FirstSeen => text(
            ui,
            &h.first_seen
                .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
                .unwrap_or_default(),
        ),
    }
}

/// Right-click menu for a row.
fn host_menu(ui: &mut egui::Ui, h: &Host, tools: &[Tool]) -> Option<Action> {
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
        copy("Name", h.display_name().map(str::to_string));
        copy("MAC address", h.mac.map(|m| m.to_string()));
        copy(
            "Whole row",
            Some(
                [
                    h.ip.to_string(),
                    h.display_name().unwrap_or("").into(),
                    h.mac.map(|m| m.to_string()).unwrap_or_default(),
                    h.vendor.clone().unwrap_or_default(),
                    h.device().unwrap_or_default(),
                    h.ports_string(),
                ]
                .join("\t"),
            ),
        );
    });
    if !h.shares.is_empty() {
        ui.menu_button("Shared folders", |ui| {
            for s in &h.shares {
                let label = match s.kind {
                    ShareKind::Printer => format!("🖨 {}", s.name),
                    _ => format!("📁 {}", s.name),
                };
                let mut b = ui.button(label);
                if let Some(c) = &s.comment {
                    b = b.on_hover_text(c);
                }
                if b.clicked() {
                    action = Some(Action::Launch(
                        launch::share(h.ip, &s.name).map_err(|e| e.to_string()),
                    ));
                    ui.close();
                }
            }
        });
    }
    if !tools.is_empty() {
        ui.menu_button("Tools", |ui| {
            for t in tools {
                if ui.button(&t.name).on_hover_text(&t.command).clicked() {
                    action = Some(Action::Launch(tools::run(t, h).map_err(|e| e.to_string())));
                    ui.close();
                }
            }
        });
    }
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
        .filter(|p| {
            lanscope_core::probe::is_http_port(*p) || lanscope_core::probe::is_https_port(*p)
        })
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
    let parts = [
        h.ip.to_string(),
        h.alias.clone().unwrap_or_default(),
        h.comment.clone().unwrap_or_default(),
        h.hostname.clone().unwrap_or_default(),
        h.netbios_name.clone().unwrap_or_default(),
        h.mdns_name.clone().unwrap_or_default(),
        h.workgroup.clone().unwrap_or_default(),
        h.mac.map(|m| m.to_string()).unwrap_or_default(),
        h.vendor.clone().unwrap_or_default(),
        h.device().unwrap_or_default(),
        h.snmp
            .as_ref()
            .and_then(|s| s.location.clone())
            .unwrap_or_default(),
        h.os_hint.clone().unwrap_or_default(),
        h.http_title.clone().unwrap_or_default(),
        h.ports_string(),
        h.shares_string(),
        if h.is_new {
            "new".into()
        } else {
            String::new()
        },
    ];
    parts.join(" ").to_lowercase()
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
        Col::Name => b
            .is_new
            .cmp(&a.is_new)
            .then_with(|| cmp_opt_str(a.display_name(), b.display_name())),
        Col::Mac => a.mac.cmp(&b.mac),
        Col::Vendor => cmp_opt_str(a.vendor.as_deref(), b.vendor.as_deref()),
        Col::Device => cmp_opt_str(a.device().as_deref(), b.device().as_deref()),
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
        Col::Shares => b.shares.len().cmp(&a.shares.len()),
        Col::Web => cmp_opt_str(
            a.http_title.as_deref().or(a.http_server.as_deref()),
            b.http_title.as_deref().or(b.http_server.as_deref()),
        ),
        Col::Comment => cmp_opt_str(a.comment.as_deref(), b.comment.as_deref()),
        Col::FirstSeen => a.first_seen.cmp(&b.first_seen),
    };
    primary.then_with(|| a.ip.cmp(&b.ip))
}
