//! Telling the user about devices that joined or left: desktop notifications and webhooks.

use lanscope_core::{notify, ScanDiff};
use std::sync::mpsc::Sender;

/// Short notification text: the first few events.
pub fn body(diff: &ScanDiff) -> String {
    let lines = diff.lines();
    let mut text: Vec<String> = lines.iter().take(5).cloned().collect();
    if lines.len() > 5 {
        text.push(format!("…and {} more", lines.len() - 5));
    }
    text.join("\n")
}

/// Fire the enabled alerts in the background. Failures come back on `notices`.
pub fn send(
    rt: &tokio::runtime::Runtime,
    diff: &ScanDiff,
    range: &str,
    desktop: bool,
    webhook: &str,
    notices: Sender<(String, bool)>,
) {
    let title = format!("{} on {range}", diff.headline());
    if desktop {
        let summary = format!("LanScope: {}", diff.headline());
        let text = body(diff);
        let tx = notices.clone();
        rt.spawn_blocking(move || {
            let r = notify_rust::Notification::new()
                .appname("LanScope")
                .summary(&summary)
                .body(&text)
                .show();
            if let Err(e) = r {
                let _ = tx.send((format!("Desktop notification failed: {e}"), true));
            }
        });
    }
    let url = webhook.trim().to_string();
    if !url.is_empty() {
        let diff = diff.clone();
        rt.spawn(async move {
            if let Err(e) = notify::send(&url, &title, &diff).await {
                let _ = notices.send((format!("Webhook failed: {e:#}"), true));
            }
        });
    }
}

/// Send a sample event so the user can check their webhook.
pub fn test_webhook(rt: &tokio::runtime::Runtime, url: &str, notices: Sender<(String, bool)>) {
    let url = url.trim().to_string();
    rt.spawn(async move {
        let mut h = lanscope_core::Host::new(std::net::Ipv4Addr::new(192, 0, 2, 1).into());
        h.alive = true;
        h.hostname = Some("test-device".into());
        let d = ScanDiff {
            joined: vec![h],
            ..Default::default()
        };
        let msg = match notify::send(&url, "test message from LanScope", &d).await {
            Ok(code) => (format!("Webhook test sent (HTTP {code})"), false),
            Err(e) => (format!("Webhook test failed: {e:#}"), true),
        };
        let _ = notices.send(msg);
    });
}
