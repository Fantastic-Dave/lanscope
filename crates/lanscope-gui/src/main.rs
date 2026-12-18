// Hide the console window on Windows release builds.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod alerts;
mod app;
mod extras;
mod launch;
mod monitors;
mod tools;
mod updates;

use eframe::egui;

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("LanScope — Network Scanner")
            .with_app_id("lanscope")
            .with_inner_size([1240.0, 740.0])
            .with_min_inner_size([760.0, 420.0])
            .with_icon(app_icon()),
        ..Default::default()
    };
    eframe::run_native(
        "LanScope",
        options,
        Box::new(|cc| Ok(Box::new(app::App::new(cc)))),
    )
}

/// A small radar-style icon drawn in code, so the binary needs no image assets.
fn app_icon() -> egui::IconData {
    const N: usize = 64;
    let mut rgba = vec![0u8; N * N * 4];
    let c = (N as f32 - 1.0) / 2.0;
    for y in 0..N {
        for x in 0..N {
            let (dx, dy) = (x as f32 - c, y as f32 - c);
            let r = (dx * dx + dy * dy).sqrt();
            let i = (y * N + x) * 4;
            if r > 31.0 {
                continue;
            }
            let ring = [10.0f32, 18.0, 26.0].iter().any(|rr| (r - rr).abs() < 1.2);
            let angle = dy.atan2(dx);
            let sweep = (-0.9..=0.0).contains(&angle) && r < 29.0;
            let (red, green, blue) = if r < 3.5 {
                (255, 255, 255)
            } else if ring {
                (120, 220, 255)
            } else if sweep {
                (40, 170, 230)
            } else {
                (18, 52, 96)
            };
            rgba[i..i + 4].copy_from_slice(&[red, green, blue, 255]);
        }
    }
    egui::IconData {
        rgba,
        width: N as u32,
        height: N as u32,
    }
}
