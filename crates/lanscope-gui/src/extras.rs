//! Credentials manager, DHCP server finder and remote (SSH/WMI) queries.

use eframe::egui::{self, Color32, RichText};
use lanscope_core::credentials::{Kind, Profile, Secrets, Store};
use lanscope_core::dhcp::{self, DhcpOffer};
use lanscope_core::remote::{self, RemoteInfo};
use lanscope_core::snmp::{AuthProtocol, PrivProtocol};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::mpsc;
use std::time::Duration;

// ── Credentials window ──────────────────────────────────────────────────────

pub struct CredForm {
    editing: Option<String>,
    name: String,
    kind: Kind,
    user: String,
    auth: AuthProtocol,
    privacy: PrivProtocol,
    port: u16,
    key_file: String,
    password: String,
    privacy_pass: String,
}

impl Default for CredForm {
    fn default() -> Self {
        CredForm {
            editing: None,
            name: String::new(),
            kind: Kind::Ssh,
            user: String::new(),
            auth: AuthProtocol::Sha1,
            privacy: PrivProtocol::Aes128,
            port: 22,
            key_file: String::new(),
            password: String::new(),
            privacy_pass: String::new(),
        }
    }
}

impl CredForm {
    fn load(p: &Profile) -> Self {
        CredForm {
            editing: Some(p.name.clone()),
            name: p.name.clone(),
            kind: p.kind,
            user: p.username.clone(),
            auth: p.snmp_auth,
            privacy: p.snmp_privacy,
            port: p.port,
            key_file: p
                .key_file
                .as_ref()
                .map(|k| k.display().to_string())
                .unwrap_or_default(),
            password: String::new(),
            privacy_pass: String::new(),
        }
    }
}

/// Returns a status message when something was saved or failed.
pub fn credentials_window(
    ctx: &egui::Context,
    open: &mut bool,
    store: &mut Store,
    form: &mut CredForm,
) -> Option<(String, bool)> {
    let mut msg = None;
    egui::Window::new("Credentials")
        .open(open)
        .default_width(620.0)
        .show(ctx, |ui| {
            ui.label(
                RichText::new(format!(
                    "Used for SNMPv3, SSH and Windows (WMI) queries. Passwords are kept in the {}, never in LanScope's settings.",
                    store.secret_backend_name()
                ))
                .weak()
                .small(),
            );
            ui.separator();
            let mut delete = None;
            egui::Grid::new("cred-list").num_columns(4).striped(true).show(ui, |ui| {
                for p in store.profiles() {
                    ui.strong(&p.name);
                    ui.label(p.kind.label());
                    ui.label(&p.username);
                    ui.horizontal(|ui| {
                        if ui.small_button("Edit").clicked() {
                            *form = CredForm::load(p);
                        }
                        if ui.small_button("Delete").clicked() {
                            delete = Some(p.name.clone());
                        }
                    });
                    ui.end_row();
                }
            });
            if let Some(name) = delete {
                msg = Some(match store.remove(&name) {
                    Ok(_) => (format!("Deleted credential '{name}'"), false),
                    Err(e) => (format!("Could not delete '{name}': {e:#}"), true),
                });
                if form.editing.as_deref() == Some(name.as_str()) {
                    *form = CredForm::default();
                }
            }
            ui.separator();
            ui.strong(if form.editing.is_some() { "Edit credential" } else { "New credential" });
            let keep = keep_hint(form);
            egui::Grid::new("cred-form").num_columns(2).show(ui, |ui| {
                ui.label("Name");
                ui.add_enabled(
                    form.editing.is_none(),
                    egui::TextEdit::singleline(&mut form.name).hint_text("e.g. switches, nas-admin"),
                );
                ui.end_row();
                ui.label("Type");
                ui.horizontal(|ui| {
                    for k in [Kind::Ssh, Kind::Windows, Kind::Snmpv3] {
                        ui.radio_value(&mut form.kind, k, k.label());
                    }
                });
                ui.end_row();
                ui.label("User name");
                let hint = match form.kind {
                    Kind::Windows => "DOMAIN\\user or .\\user",
                    _ => "user",
                };
                ui.text_edit_singleline(&mut form.user).on_hover_text(hint);
                ui.end_row();
                match form.kind {
                    Kind::Snmpv3 => {
                        ui.label("Authentication");
                        egui::ComboBox::from_id_salt("auth")
                            .selected_text(form.auth.label())
                            .show_ui(ui, |ui| {
                                for a in AuthProtocol::ALL {
                                    ui.selectable_value(&mut form.auth, a, a.label());
                                }
                            });
                        ui.end_row();
                        ui.label("Auth passphrase");
                        ui.add(
                            egui::TextEdit::singleline(&mut form.password)
                                .password(true)
                                .hint_text(keep),
                        );
                        ui.end_row();
                        ui.label("Privacy");
                        egui::ComboBox::from_id_salt("priv")
                            .selected_text(form.privacy.label())
                            .show_ui(ui, |ui| {
                                for p in PrivProtocol::ALL {
                                    ui.selectable_value(&mut form.privacy, p, p.label());
                                }
                            });
                        ui.end_row();
                        ui.label("Privacy passphrase");
                        ui.add(
                            egui::TextEdit::singleline(&mut form.privacy_pass)
                                .password(true)
                                .hint_text(keep),
                        );
                        ui.end_row();
                    }
                    Kind::Ssh => {
                        ui.label("Port");
                        ui.add(egui::DragValue::new(&mut form.port).range(1..=65535));
                        ui.end_row();
                        ui.label("Private key file");
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut form.key_file)
                                    .hint_text("optional — password login if empty")
                                    .desired_width(260.0),
                            );
                            if ui.button("Browse…").clicked() {
                                if let Some(p) = rfd::FileDialog::new().pick_file() {
                                    form.key_file = p.display().to_string();
                                }
                            }
                        });
                        ui.end_row();
                        ui.label(if form.key_file.is_empty() { "Password" } else { "Key passphrase" });
                        ui.add(
                            egui::TextEdit::singleline(&mut form.password)
                                .password(true)
                                .hint_text(keep),
                        );
                        ui.end_row();
                    }
                    Kind::Windows => {
                        ui.label("Password");
                        ui.add(
                            egui::TextEdit::singleline(&mut form.password)
                                .password(true)
                                .hint_text(keep),
                        );
                        ui.end_row();
                    }
                }
            });
            ui.horizontal(|ui| {
                if ui.button(RichText::new("Save").strong()).clicked() {
                    let mut p = Profile::new(&form.name, form.kind, &form.user);
                    p.snmp_auth = form.auth;
                    p.snmp_privacy = form.privacy;
                    p.port = form.port;
                    p.key_file = (!form.key_file.trim().is_empty())
                        .then(|| form.key_file.trim().into());
                    let opt = |s: &str| (!s.is_empty()).then(|| s.to_string());
                    let secrets = Secrets {
                        password: opt(&form.password),
                        privacy: opt(&form.privacy_pass),
                    };
                    let name = p.name.clone();
                    msg = Some(match store.save(p, &secrets) {
                        Ok(()) => {
                            *form = CredForm::default();
                            (format!("Saved credential '{name}'"), false)
                        }
                        Err(e) => (format!("Could not save '{name}': {e:#}"), true),
                    });
                }
                if ui.button("Clear form").clicked() {
                    *form = CredForm::default();
                }
            });
        });
    msg
}

fn keep_hint(form: &CredForm) -> &'static str {
    if form.editing.is_some() {
        "leave empty to keep the saved one"
    } else {
        ""
    }
}

// ── DHCP window ─────────────────────────────────────────────────────────────

#[derive(Default)]
pub struct DhcpWindow {
    pub open: bool,
    rx: Option<mpsc::Receiver<Result<Vec<DhcpOffer>, String>>>,
    result: Option<Result<Vec<DhcpOffer>, String>>,
}

impl DhcpWindow {
    fn start(&mut self, rt: &tokio::runtime::Runtime, ctx: &egui::Context) {
        let (tx, rx) = mpsc::channel();
        let repaint = ctx.clone();
        rt.spawn(async move {
            let r = dhcp::discover(Duration::from_secs(3))
                .await
                .map_err(|e| format!("{e:#}"));
            let _ = tx.send(r);
            repaint.request_repaint();
        });
        self.rx = Some(rx);
        self.result = None;
    }

    pub fn show(&mut self, rt: &tokio::runtime::Runtime, ctx: &egui::Context) {
        if let Some(rx) = &self.rx {
            if let Ok(r) = rx.try_recv() {
                self.result = Some(r);
                self.rx = None;
            }
        }
        let mut open = self.open;
        let mut run = false;
        egui::Window::new("DHCP servers")
            .open(&mut open)
            .default_width(640.0)
            .show(ctx, |ui| {
                ui.label(
                    "Asks every DHCP server on your networks to make an offer, without accepting \
                     any. More than one server usually means a rogue or misconfigured device.",
                );
                ui.label(
                    RichText::new("Needs administrator (Windows) or root (macOS/Linux) rights.")
                        .weak()
                        .small(),
                );
                ui.horizontal(|ui| {
                    if self.rx.is_some() {
                        ui.spinner();
                        ui.label("Listening for offers…");
                    } else if ui.button("Find DHCP servers").clicked() {
                        run = true;
                    }
                });
                ui.separator();
                match &self.result {
                    None => {}
                    Some(Err(e)) => {
                        ui.colored_label(ui.visuals().error_fg_color, e);
                    }
                    Some(Ok(offers)) if offers.is_empty() => {
                        ui.label("No DHCP server answered.");
                    }
                    Some(Ok(offers)) => {
                        if dhcp::rogue_suspected(offers) {
                            ui.colored_label(
                                ui.visuals().warn_fg_color,
                                format!(
                                    "⚠ {} DHCP servers answered — check for a rogue server.",
                                    offers.len()
                                ),
                            );
                        }
                        let ips = |v: &[std::net::Ipv4Addr]| {
                            v.iter()
                                .map(|a| a.to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        };
                        egui::Grid::new("dhcp-grid")
                            .num_columns(6)
                            .striped(true)
                            .show(ui, |ui| {
                                for h in ["Server", "Offered", "Router", "DNS", "Lease", "Domain"] {
                                    ui.strong(h);
                                }
                                ui.end_row();
                                for o in offers {
                                    ui.monospace(o.server.to_string());
                                    ui.monospace(o.offered.to_string());
                                    ui.label(ips(&o.routers));
                                    ui.label(ips(&o.dns));
                                    ui.label(
                                        o.lease_secs
                                            .map(|s| lanscope_core::snmp::format_uptime(s as u64))
                                            .unwrap_or_default(),
                                    );
                                    ui.label(o.domain.clone().unwrap_or_default());
                                    ui.end_row();
                                }
                            });
                    }
                }
            });
        if run {
            self.start(rt, ctx);
        }
        self.open = open;
    }
}

// ── Remote queries ──────────────────────────────────────────────────────────

pub enum RemoteState {
    Busy,
    Done(Box<Result<RemoteInfo, String>>),
}

pub struct RemoteQueries {
    tx: mpsc::Sender<(IpAddr, Result<RemoteInfo, String>)>,
    rx: mpsc::Receiver<(IpAddr, Result<RemoteInfo, String>)>,
    pub states: HashMap<IpAddr, RemoteState>,
    /// Chosen credential name; empty = current Windows login (WMI).
    pub choice: String,
}

impl Default for RemoteQueries {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel();
        RemoteQueries {
            tx,
            rx,
            states: HashMap::new(),
            choice: String::new(),
        }
    }
}

impl RemoteQueries {
    pub fn pump(&mut self) {
        while let Ok((ip, r)) = self.rx.try_recv() {
            self.states.insert(ip, RemoteState::Done(Box::new(r)));
        }
    }

    pub fn start(
        &mut self,
        rt: &tokio::runtime::Runtime,
        ctx: &egui::Context,
        store: &Store,
        ip: IpAddr,
    ) {
        let choice = self.choice.clone();
        let tx = self.tx.clone();
        let repaint = ctx.clone();
        let cred = if choice.is_empty() {
            Ok(None)
        } else {
            match store.get(&choice).cloned() {
                Some(p) => store
                    .secrets(&choice)
                    .map(|s| Some((p, s)))
                    .map_err(|e| format!("{e:#}")),
                None => Err(format!("no saved credential named '{choice}'")),
            }
        };
        self.states.insert(ip, RemoteState::Busy);
        rt.spawn(async move {
            let r = match cred {
                Err(e) => Err(e),
                Ok(None) => remote::wmi_info(ip, None)
                    .await
                    .map_err(|e| format!("{e:#}")),
                Ok(Some((p, s))) => match p.kind {
                    Kind::Ssh => remote::ssh_info(ip, &p, &s).await,
                    Kind::Windows => remote::wmi_info(ip, Some((&p, &s))).await,
                    Kind::Snmpv3 => Err(anyhow::anyhow!("pick an SSH or Windows credential")),
                }
                .map_err(|e| format!("{e:#}")),
            };
            let _ = tx.send((ip, r));
            repaint.request_repaint();
        });
    }

    /// The "Remote information" part of the details window.
    pub fn section(
        &mut self,
        ui: &mut egui::Ui,
        rt: &tokio::runtime::Runtime,
        store: &Store,
        ip: IpAddr,
    ) {
        ui.separator();
        ui.strong("Remote information");
        let options: Vec<(String, String)> = store
            .profiles()
            .filter(|p| p.kind != Kind::Snmpv3)
            .map(|p| (p.name.clone(), format!("{} ({})", p.name, p.kind.label())))
            .collect();
        if options.is_empty() && !cfg!(windows) {
            ui.label(
                RichText::new("Add an SSH credential under Tools → Credentials to ask this machine about its OS, hardware, disks and users.")
                    .weak(),
            );
            return;
        }
        if !cfg!(windows) && self.choice.is_empty() {
            self.choice = options[0].0.clone();
        }
        ui.horizontal(|ui| {
            let current = if self.choice.is_empty() {
                "My Windows login (WMI)".to_string()
            } else {
                options
                    .iter()
                    .find(|(n, _)| *n == self.choice)
                    .map(|(_, l)| l.clone())
                    .unwrap_or(self.choice.clone())
            };
            egui::ComboBox::from_id_salt("remote-cred")
                .selected_text(current)
                .show_ui(ui, |ui| {
                    if cfg!(windows) {
                        ui.selectable_value(
                            &mut self.choice,
                            String::new(),
                            "My Windows login (WMI)",
                        );
                    }
                    for (n, l) in &options {
                        ui.selectable_value(&mut self.choice, n.clone(), l);
                    }
                });
            let busy = matches!(self.states.get(&ip), Some(RemoteState::Busy));
            if busy {
                ui.spinner();
            } else if ui.button("Query").clicked() {
                self.start(rt, ui.ctx(), store, ip);
            }
        });
        match self.states.get(&ip).map(|s| match s {
            RemoteState::Busy => None,
            RemoteState::Done(r) => Some(r.as_ref()),
        }) {
            Some(Some(Ok(info))) => {
                egui::Grid::new(("remote-grid", ip))
                    .num_columns(2)
                    .striped(true)
                    .show(ui, |ui| {
                        for (k, v) in info.rows() {
                            ui.label(RichText::new(k).strong());
                            ui.add(egui::Label::new(v).wrap());
                            ui.end_row();
                        }
                    });
                ui.label(RichText::new(format!("via {}", info.method)).weak().small());
            }
            Some(Some(Err(e))) => {
                ui.colored_label(ui.visuals().error_fg_color, e);
            }
            _ => {}
        }
    }
}

/// Small red "conflict" badge for the table.
pub fn conflict_badge(ui: &mut egui::Ui, text: &str) {
    ui.label(
        RichText::new(" IP CONFLICT ")
            .small()
            .strong()
            .color(Color32::WHITE)
            .background_color(Color32::from_rgb(200, 50, 50)),
    )
    .on_hover_text(text);
}
