//! Webhook alerts for scan changes (devices joining or leaving).
//!
//! The JSON body carries the message as both `text` (Slack, Mattermost, Google Chat,
//! Rocket.Chat) and `content` (Discord), plus a structured `events` list for anything
//! else (Home Assistant, n8n, Node-RED…). ntfy.sh accepts it as-is.

use crate::diff::{describe, ScanDiff};
use crate::model::Host;
use anyhow::{anyhow, bail, Context, Result};
use serde_json::json;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

struct Url {
    tls: bool,
    host: String,
    port: u16,
    path: String,
}

fn parse_url(url: &str) -> Result<Url> {
    let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        bail!("webhook URL must start with http:// or https://");
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (h, after) = stripped
            .split_once(']')
            .ok_or_else(|| anyhow!("bad IPv6 address in URL"))?;
        let port = after.strip_prefix(':').map(str::parse).transpose()?;
        (h.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_string(), Some(p.parse()?))
    } else {
        (authority.to_string(), None)
    };
    if host.is_empty() || authority.contains('@') {
        bail!("unsupported webhook URL");
    }
    Ok(Url {
        port: port.unwrap_or(if tls { 443 } else { 80 }),
        tls,
        host,
        path,
    })
}

/// The JSON a webhook receives.
pub fn payload(title: &str, diff: &ScanDiff) -> serde_json::Value {
    let mut text = format!("LanScope: {title}");
    for line in diff.lines().iter().take(30) {
        text.push('\n');
        text.push_str(line);
    }
    let event = |kind: &str, h: &Host| {
        json!({
            "event": kind,
            "ip": h.ip,
            "name": h.display_name(),
            "mac": h.mac,
            "vendor": h.vendor,
            "type": h.kind.map(|k| k.label()),
            "description": describe(h),
        })
    };
    let mut events: Vec<serde_json::Value> = Vec::new();
    events.extend(diff.joined.iter().map(|h| event("joined", h)));
    events.extend(diff.left.iter().map(|h| event("left", h)));
    for c in &diff.changed {
        let mut e = event("changed", &c.after);
        e["changes"] = json!(c.changes);
        events.push(e);
    }
    json!({ "text": text, "content": text, "title": title, "events": events })
}

/// POST `body` as JSON. Returns the HTTP status; fails on a non-2xx answer.
pub async fn post_json(url: &str, body: &serde_json::Value) -> Result<u16> {
    let u = parse_url(url)?;
    let body = serde_json::to_vec(body)?;
    let host_header = if (u.tls && u.port == 443) || (!u.tls && u.port == 80) {
        u.host.clone()
    } else {
        format!("{}:{}", u.host, u.port)
    };
    let mut req = format!(
        "POST {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: LanScope/{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        u.path,
        env!("CARGO_PKG_VERSION"),
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(&body);

    let wait = Duration::from_secs(10);
    let tcp = tokio::time::timeout(wait, TcpStream::connect((u.host.as_str(), u.port)))
        .await
        .context("webhook connection timed out")??;
    let status = if u.tls {
        let name = rustls::pki_types::ServerName::try_from(u.host.clone())
            .map_err(|_| anyhow!("invalid host name {}", u.host))?;
        let tls = tokio::time::timeout(wait, connector().connect(name, tcp))
            .await
            .context("TLS handshake timed out")??;
        exchange(tls, &req, wait).await?
    } else {
        exchange(tcp, &req, wait).await?
    };
    if !(200..300).contains(&status) {
        bail!("webhook answered HTTP {status}");
    }
    Ok(status)
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    mut s: S,
    req: &[u8],
    wait: Duration,
) -> Result<u16> {
    tokio::time::timeout(wait, s.write_all(req)).await??;
    let mut buf = vec![0u8; 1024];
    let n = tokio::time::timeout(wait, s.read(&mut buf)).await??;
    let head = String::from_utf8_lossy(&buf[..n]);
    head.split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| anyhow!("no HTTP response from webhook"))
}

/// Normal, verifying TLS (public certificate authorities) for webhooks.
fn connector() -> tokio_rustls::TlsConnector {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    let cfg = CONFIG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)] // see probe.rs: ring keeps Windows builds C-toolchain free
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("ring supports the default TLS versions")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    });
    tokio_rustls::TlsConnector::from(cfg.clone())
}

/// Send a scan-change alert.
pub async fn send(url: &str, title: &str, diff: &ScanDiff) -> Result<u16> {
    post_json(url, &payload(title, diff)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let u = parse_url("https://hooks.slack.com/services/T0/B0/xyz").unwrap();
        assert!(u.tls && u.port == 443 && u.host == "hooks.slack.com");
        assert_eq!(u.path, "/services/T0/B0/xyz");
        let u = parse_url("http://192.168.1.5:8123/api/webhook/abc").unwrap();
        assert!(!u.tls && u.port == 8123);
        let u = parse_url("http://[fd00::5]:9000").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str()),
            ("fd00::5", 9000, "/")
        );
        assert!(parse_url("ftp://x").is_err());
        assert!(parse_url("http://user:pw@x/").is_err());
    }

    #[tokio::test]
    async fn posts_to_local_receiver() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut data = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = s.read(&mut buf).await.unwrap();
                data.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&data);
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .unwrap()
                        .parse()
                        .unwrap();
                    if body.len() >= len {
                        break;
                    }
                }
            }
            s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8(data).unwrap()
        });
        let mut h = Host::new("10.0.0.7".parse().unwrap());
        h.alive = true;
        h.hostname = Some("doorbell".into());
        let d = ScanDiff {
            joined: vec![h],
            ..Default::default()
        };
        let status = send(&format!("http://127.0.0.1:{port}/hook"), "1 joined", &d)
            .await
            .unwrap();
        assert_eq!(status, 204);
        let req = server.await.unwrap();
        assert!(req.starts_with("POST /hook HTTP/1.1"));
        let body: serde_json::Value =
            serde_json::from_str(req.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(body["events"][0]["event"], "joined");
        assert!(body["content"].as_str().unwrap().contains("doorbell"));
    }
}
