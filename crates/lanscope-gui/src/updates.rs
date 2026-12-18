//! Opt-in update checks and self-update (Help → Check for updates…).

use eframe::egui::{self, Color32, RichText};
use lanscope_core::update::{self, Check, CheckError, Installed, LaunchResult, Release, Settings};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

enum State {
    Idle,
    Checking,
    Checked(Result<Check, CheckError>),
    Installing(Box<Release>),
    Installed(Installed),
    InstallFailed(String),
}

enum Banner {
    /// First start: ask whether to check at startup. Nothing is sent until the user says yes.
    Ask,
    Available(Box<Release>),
    SourceGone(String),
}

enum Msg {
    Launch(Option<LaunchResult>),
    Manual(Result<Check, CheckError>),
    Installed(Result<Installed, String>),
}

pub struct Updater {
    settings: Settings,
    pub open: bool,
    state: State,
    banner: Option<Banner>,
    source_text: String,
    tx: mpsc::Sender<Msg>,
    rx: mpsc::Receiver<Msg>,
    progress: Arc<(AtomicU64, AtomicU64)>,
}

const WARN: Color32 = Color32::from_rgb(230, 160, 40);

impl Updater {
    pub fn new(ctx: &egui::Context) -> Self {
        update::cleanup_old_binaries();
        let settings = Settings::load();
        let (tx, rx) = mpsc::channel();
        let u = Updater {
            source_text: settings.repo.clone().unwrap_or_default(),
            banner: (!settings.asked).then_some(Banner::Ask),
            settings,
            open: false,
            state: State::Idle,
            tx,
            rx,
            progress: Arc::default(),
        };
        u.launch_check(ctx);
        u
    }

    /// Runs the startup check in the background if the user opted in and one is due.
    fn launch_check(&self, ctx: &egui::Context) {
        if !self.settings.launch_check_due(chrono::Utc::now()) {
            return;
        }
        let (tx, ctx) = (self.tx.clone(), ctx.clone());
        std::thread::spawn(move || {
            let _ = tx.send(Msg::Launch(update::launch_check(Duration::from_secs(10))));
            ctx.request_repaint();
        });
    }

    pub fn check_now(&mut self, ctx: &egui::Context) {
        if matches!(self.state, State::Checking | State::Installing(_)) {
            return;
        }
        self.state = State::Checking;
        let (tx, ctx) = (self.tx.clone(), ctx.clone());
        std::thread::spawn(move || {
            let _ = tx.send(Msg::Manual(update::manual_check(Duration::from_secs(20))));
            ctx.request_repaint();
        });
    }

    fn install(&mut self, ctx: &egui::Context, rel: Box<Release>) {
        self.progress.0.store(0, Ordering::Relaxed);
        self.progress
            .1
            .store(rel.asset.as_ref().map_or(0, |a| a.size), Ordering::Relaxed);
        let (tx, ctx2, progress) = (self.tx.clone(), ctx.clone(), self.progress.clone());
        let r = rel.clone();
        std::thread::spawn(move || {
            let result = update::install(&r, |done, total| {
                progress.0.store(done, Ordering::Relaxed);
                progress.1.store(total, Ordering::Relaxed);
                ctx2.request_repaint_after(Duration::from_millis(100));
            })
            .map_err(|e| format!("Update failed: {e:#}"));
            let _ = tx.send(Msg::Installed(result));
            ctx2.request_repaint();
        });
        self.state = State::Installing(rel);
    }

    fn change(&mut self, f: impl FnOnce(&mut Settings)) -> Result<(), String> {
        // Re-read first: the CLI may have changed the file meanwhile.
        let mut s = Settings::load();
        f(&mut s);
        let r = s
            .save()
            .map_err(|e| format!("Couldn't save update settings: {e}"));
        self.settings = s;
        r
    }

    fn set_check_on_launch(&mut self, ctx: &egui::Context, on: bool) {
        let _ = self.change(|s| {
            s.check_on_launch = on;
            s.asked = true;
        });
        if on {
            self.launch_check(ctx);
        }
    }

    fn skip(&mut self, v: &update::Version) {
        let v = v.to_string();
        let _ = self.change(|s| s.skip_version = Some(v));
        self.banner = None;
    }

    pub fn pump(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                Msg::Launch(Some(r)) => {
                    self.settings = Settings::load();
                    if r.source_stopped {
                        if let Err(e) = &r.result {
                            self.banner = Some(Banner::SourceGone(e.to_string()));
                        }
                    } else if let (true, Ok(Check::Available(rel))) = (r.announce, r.result) {
                        self.banner = Some(Banner::Available(rel));
                    }
                    // Unreachable / rate limited at startup: stay quiet and back off.
                }
                Msg::Launch(None) => {}
                Msg::Manual(r) => {
                    self.settings = Settings::load();
                    self.state = State::Checked(r);
                }
                Msg::Installed(Ok(i)) => {
                    self.banner = None;
                    self.state = State::Installed(i);
                }
                Msg::Installed(Err(e)) => self.state = State::InstallFailed(e),
            }
        }
    }

    pub fn has_banner(&self) -> bool {
        self.banner.is_some()
    }

    /// The strip under the toolbar: first-run question, new version, or source gone.
    pub fn banner(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let mut close = false;
        ui.horizontal_wrapped(|ui| match &self.banner {
            Some(Banner::Ask) => {
                ui.label("🔔 Check for new versions of LanScope when it starts?");
                ui.label(RichText::new("It only contacts GitHub if you turn this on.").weak());
                if ui.button("Yes, check at startup").clicked() {
                    self.set_check_on_launch(&ctx, true);
                    close = true;
                }
                if ui.button("No thanks").clicked() {
                    self.set_check_on_launch(&ctx, false);
                    close = true;
                }
            }
            Some(Banner::Available(rel)) => {
                ui.label(
                    RichText::new(format!(
                        "⬆ LanScope {} is available (you have {}).",
                        rel.version,
                        update::CURRENT_VERSION
                    ))
                    .strong(),
                );
                if ui.button("What's new…").clicked() {
                    self.state = State::Checked(Ok(Check::Available(rel.clone())));
                    self.open = true;
                    close = true;
                }
                let v = rel.version.clone();
                if ui.button("Skip this version").clicked() {
                    self.skip(&v);
                }
                if ui.button("Later").clicked() {
                    close = true;
                }
            }
            Some(Banner::SourceGone(msg)) => {
                ui.label(RichText::new(format!("⚠ {}.", capitalize(msg))).color(WARN));
                ui.label("Startup update checks are paused.");
                if ui.button("Update settings…").clicked() {
                    self.open = true;
                    close = true;
                }
                if ui.button("Dismiss").clicked() {
                    close = true;
                }
            }
            None => {}
        });
        if close {
            self.banner = None;
        }
    }

    pub fn window(&mut self, ctx: &egui::Context) {
        if !self.open {
            return;
        }
        let mut open = true;
        let mut install = None;
        let mut skip = None;
        let mut check = false;
        egui::Window::new("Updates")
            .open(&mut open)
            .default_width(520.0)
            .collapsible(false)
            .show(ctx, |ui| {
                ui.label(format!("You have LanScope {}.", update::CURRENT_VERSION));
                let mut on = self.settings.check_on_launch;
                if ui
                    .checkbox(&mut on, "Check for updates when LanScope starts")
                    .on_hover_text("Off unless you turn it on. At most once an hour; if GitHub can't be reached it waits longer before trying again.")
                    .changed()
                {
                    self.set_check_on_launch(ctx, on);
                }
                if self.settings.check_on_launch && self.settings.source_gone() {
                    ui.label(
                        RichText::new(format!(
                            "Paused: github.com/{} wasn't found the last {} times. Set a new source below, or check now to try again.",
                            self.settings.repo(),
                            self.settings.gone_count
                        ))
                        .color(WARN),
                    );
                }

                ui.collapsing(format!("Update source: github.com/{}", self.settings.repo()), |ui| {
                    ui.label(RichText::new("If the project moves to a new GitHub home (or you use a fork), enter it as owner/name.").weak());
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.source_text)
                                .hint_text(update::DEFAULT_REPO)
                                .desired_width(260.0),
                        );
                        if ui.button("Use").clicked() {
                            let t = self.source_text.trim().trim_start_matches("https://github.com/").trim_end_matches('/').to_string();
                            let mut err = None;
                            let _ = self.change(|s| {
                                if let Err(e) = s.set_repo((!t.is_empty()).then_some(t)) {
                                    err = Some(e.to_string());
                                }
                            });
                            self.state = match err {
                                Some(e) => State::InstallFailed(e),
                                None => State::Idle,
                            };
                        }
                        if ui.button("Official").clicked() {
                            self.source_text.clear();
                            let _ = self.change(|s| {
                                let _ = s.set_repo(None);
                            });
                            self.state = State::Idle;
                        }
                    });
                });
                ui.separator();

                match &self.state {
                    State::Idle => {}
                    State::Checking => {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(format!("Checking github.com/{} …", self.settings.repo()));
                        });
                    }
                    State::Checked(Ok(Check::UpToDate { latest })) => {
                        ui.label(
                            RichText::new(format!("✔ You have the latest version (newest release: {latest})."))
                                .color(Color32::from_rgb(90, 190, 110)),
                        );
                    }
                    State::Checked(Ok(Check::Available(rel))) => {
                        ui.heading(format!("LanScope {} is available", rel.version));
                        if let Some(t) = rel.published {
                            ui.label(RichText::new(format!("Released {}", t.with_timezone(&chrono::Local).format("%-d %B %Y"))).weak());
                        }
                        if !rel.notes.trim().is_empty() {
                            egui::ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                                release_notes(ui, &rel.notes);
                            });
                        }
                        let blocker = rel.install_blocker().or_else(update::self_update_blocker);
                        ui.horizontal(|ui| {
                            let size = rel.asset.as_ref().map(|a| format!(" ({:.1} MB)", a.size as f64 / 1e6)).unwrap_or_default();
                            if ui
                                .add_enabled(blocker.is_none(), egui::Button::new(format!("Download and install{size}")))
                                .clicked()
                            {
                                install = Some(rel.clone());
                            }
                            if ui.button("Open release page").clicked() {
                                let _ = open::that_detached(&rel.page);
                            }
                            if ui.button("Skip this version").clicked() {
                                skip = Some(rel.version.clone());
                            }
                        });
                        if let Some(why) = blocker {
                            ui.label(RichText::new(format!("Can't update automatically: {why}. Use the release page instead.")).color(WARN));
                        } else {
                            ui.label(RichText::new("The download is checked against the release's SHA-256 checksums before anything is replaced.").weak());
                        }
                    }
                    State::Checked(Err(e)) => {
                        ui.label(RichText::new(format!("{}.", capitalize(&e.to_string()))).color(WARN));
                    }
                    State::Installing(rel) => {
                        let (done, total) = (self.progress.0.load(Ordering::Relaxed), self.progress.1.load(Ordering::Relaxed));
                        ui.label(format!("Downloading LanScope {} …", rel.version));
                        let f = if total > 0 { done as f32 / total as f32 } else { 0.0 };
                        ui.add(egui::ProgressBar::new(f).show_percentage());
                    }
                    State::Installed(i) => {
                        ui.label(
                            RichText::new(format!("✔ LanScope {} is installed (checksum verified).", i.version))
                                .color(Color32::from_rgb(90, 190, 110)),
                        );
                        ui.label("Restart LanScope to start using it.");
                        if ui.button("Restart now").clicked() {
                            match update::relaunch() {
                                Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                                Err(e) => {
                                    self.state = State::InstallFailed(format!(
                                        "Couldn't start the new version ({e:#}); please start LanScope again yourself."
                                    ))
                                }
                            }
                            return;
                        }
                    }
                    State::InstallFailed(e) => {
                        ui.label(RichText::new(e).color(WARN));
                    }
                }

                ui.add_space(4.0);
                let busy = matches!(self.state, State::Checking | State::Installing(_));
                if ui.add_enabled(!busy, egui::Button::new("Check now")).clicked() {
                    check = true;
                }
            });
        if let Some(rel) = install {
            self.install(ctx, rel);
        }
        if let Some(v) = skip {
            self.skip(&v);
            self.state = State::Idle;
        }
        if check {
            self.check_now(ctx);
        }
        // Keep the window while installing, so the result isn't lost.
        self.open = open || matches!(self.state, State::Installing(_));
    }
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

/// Shows release notes written in simple Markdown (headings, bullets, **bold**, `code`).
fn release_notes(ui: &mut egui::Ui, notes: &str) {
    for line in notes.trim().lines() {
        let t = line.trim_end();
        let plain = t.replace("**", "").replace('`', "");
        if let Some(h) = plain.trim_start().strip_prefix('#') {
            ui.add_space(2.0);
            ui.label(RichText::new(h.trim_start_matches('#').trim()).strong());
        } else if let Some(b) = plain
            .trim_start()
            .strip_prefix("- ")
            .or_else(|| plain.trim_start().strip_prefix("* "))
        {
            let indent = (t.len() - t.trim_start().len()) as f32 * 4.0;
            ui.horizontal_wrapped(|ui| {
                ui.add_space(indent);
                ui.label(format!("•  {b}"));
            });
        } else if !plain.trim().is_empty() {
            ui.label(plain);
        }
    }
}
