//! Live latency monitor windows: one per host, pinging once a second and charting
//! round-trip time, loss and jitter.

use eframe::egui::{self, Color32, RichText, Stroke};
use lanscope_core::monitor::{Pinger, Stats};
use lanscope_core::CancellationToken;
use std::net::IpAddr;
use std::sync::mpsc;
use std::time::{Duration, Instant};

enum Msg {
    Method(String),
    Sample(Option<Duration>),
}

pub struct Monitor {
    pub ip: IpAddr,
    label: String,
    method: String,
    stats: Stats,
    rx: mpsc::Receiver<Msg>,
    cancel: CancellationToken,
    paused: bool,
}

impl Monitor {
    pub fn start(
        rt: &tokio::runtime::Runtime,
        ctx: &egui::Context,
        ip: IpAddr,
        tcp_port: Option<u16>,
        label: String,
    ) -> Self {
        let (tx, rx) = mpsc::channel();
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let repaint = ctx.clone();
        rt.spawn(async move {
            let mut pinger = Pinger::new(ip, tcp_port, Duration::from_millis(1000));
            let _ = tx.send(Msg::Method(pinger.method().to_string()));
            loop {
                let started = Instant::now();
                let r = tokio::select! {
                    r = pinger.ping() => r,
                    _ = token.cancelled() => break,
                };
                if tx.send(Msg::Sample(r)).is_err() {
                    break;
                }
                repaint.request_repaint();
                let wait = Duration::from_secs(1).saturating_sub(started.elapsed());
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = token.cancelled() => break,
                }
            }
        });
        Monitor {
            ip,
            label,
            method: "starting…".into(),
            stats: Stats::default(),
            rx,
            cancel,
            paused: false,
        }
    }

    fn pump(&mut self) {
        while let Ok(m) = self.rx.try_recv() {
            match m {
                Msg::Method(s) => self.method = s,
                Msg::Sample(s) if !self.paused => self.stats.record(s),
                Msg::Sample(_) => {}
            }
        }
    }

    /// Draw the window; returns false once the user closed it.
    pub fn show(&mut self, ctx: &egui::Context) -> bool {
        self.pump();
        let mut open = true;
        egui::Window::new(format!("Monitor {}", self.ip))
            .id(egui::Id::unique(("monitor", self.ip)))
            .open(&mut open)
            .default_width(520.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.strong(&self.label);
                    ui.label(RichText::new(format!("· {}", self.method)).weak());
                });
                let s = &self.stats;
                let fmt = |v: Option<f64>| v.map(|v| format!("{v:.1} ms")).unwrap_or("–".into());
                egui::Grid::new(("mon-stats", self.ip))
                    .num_columns(6)
                    .show(ui, |ui| {
                        ui.label("Last");
                        ui.strong(fmt(s.last_ms));
                        ui.label("Average");
                        ui.strong(fmt(s.avg_ms()));
                        ui.label("Jitter");
                        ui.strong(format!("{:.1} ms", s.jitter_ms));
                        ui.end_row();
                        ui.label("Min / max");
                        ui.strong(format!("{} / {}", fmt(s.min_ms), fmt(s.max_ms)));
                        ui.label("Loss");
                        ui.strong(format!(
                            "{:.1}% ({}/{})",
                            s.loss_pct(),
                            s.sent - s.received,
                            s.sent
                        ));
                        ui.label("Quality");
                        let q = s.quality();
                        let color = match q {
                            "excellent" | "good" => Color32::from_rgb(52, 168, 83),
                            "fair" => Color32::from_rgb(230, 160, 20),
                            "poor" | "down" => ui.visuals().error_fg_color,
                            _ => ui.visuals().weak_text_color(),
                        };
                        ui.label(RichText::new(q).strong().color(color));
                        ui.end_row();
                    });
                chart(ui, s);
                ui.horizontal(|ui| {
                    let label = if self.paused {
                        "▶ Resume"
                    } else {
                        "⏸ Pause"
                    };
                    if ui.button(label).clicked() {
                        self.paused = !self.paused;
                    }
                    if ui.button("Reset").clicked() {
                        self.stats = Stats::default();
                    }
                    ui.label(
                        RichText::new("one probe per second · last 5 minutes")
                            .weak()
                            .small(),
                    );
                });
            });
        if !open {
            self.cancel.cancel();
        }
        open
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

fn chart(ui: &mut egui::Ui, s: &Stats) {
    let width = ui.available_width().max(300.0);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 150.0), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    let visuals = ui.visuals();
    painter.rect_filled(rect, 4.0, visuals.extreme_bg_color);

    let max = s.recent.iter().flatten().fold(0.5_f64, |m, v| m.max(*v)) * 1.2;
    let grid = Stroke::new(1.0, visuals.weak_text_color().gamma_multiply(0.25));
    for frac in [0.25, 0.5, 0.75] {
        let y = rect.bottom() - rect.height() * frac;
        painter.line_segment(
            [egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)],
            grid,
        );
    }
    painter.text(
        rect.left_top() + egui::vec2(6.0, 4.0),
        egui::Align2::LEFT_TOP,
        format!("{max:.1} ms"),
        egui::FontId::proportional(11.0),
        visuals.weak_text_color(),
    );

    // Show at least a minute, growing to the full window, newest at the right.
    let span = s.recent.len().clamp(60, Stats::WINDOW);
    let n = span as f32;
    let start = span.saturating_sub(s.recent.len()) as f32;
    let x = |i: usize| rect.left() + rect.width() * (start + i as f32) / (n - 1.0);
    let y = |v: f64| rect.bottom() - (rect.height() - 6.0) * (v / max) as f32;
    let line = Stroke::new(1.6, Color32::from_rgb(60, 150, 230));
    let lost = Stroke::new(1.5, visuals.error_fg_color);
    let mut prev: Option<egui::Pos2> = None;
    for (i, sample) in s.recent.iter().enumerate() {
        match sample {
            Some(v) => {
                let p = egui::pos2(x(i), y(*v));
                if let Some(q) = prev {
                    painter.line_segment([q, p], line);
                }
                prev = Some(p);
            }
            None => {
                let xi = x(i);
                painter.line_segment(
                    [
                        egui::pos2(xi, rect.bottom()),
                        egui::pos2(xi, rect.bottom() - 18.0),
                    ],
                    lost,
                );
                prev = None;
            }
        }
    }
}
