//! Light-weight application probes: banner grabbing and HTTP title/server detection.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Ports whose services greet the client first (SSH, FTP, SMTP, POP3, IMAP, MySQL...).
pub fn speaks_first(port: u16) -> bool {
    matches!(port, 21 | 22 | 23 | 25 | 110 | 143 | 587 | 3306 | 5900)
}

/// Plain-HTTP ports worth asking for a page title.
pub fn is_http_port(port: u16) -> bool {
    matches!(
        port,
        80 | 81 | 3000 | 5000 | 8000 | 8006 | 8008 | 8080 | 8081 | 8123 | 8888 | 9000 | 9090
    )
}

/// Read whatever the server says first, as one printable line.
pub async fn grab_banner(ip: IpAddr, port: u16, wait: Duration) -> Option<String> {
    let mut s = timeout(wait, TcpStream::connect(SocketAddr::new(ip, port)))
        .await
        .ok()?
        .ok()?;
    let mut buf = [0u8; 512];
    let n = timeout(wait, s.read(&mut buf)).await.ok()?.ok()?;
    clean_line(&buf[..n])
}

fn clean_line(bytes: &[u8]) -> Option<String> {
    let text: String = String::from_utf8_lossy(bytes)
        .lines()
        .next()?
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect();
    let text = text.trim().to_string();
    (!text.is_empty()).then_some(text)
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct HttpInfo {
    pub status: Option<u16>,
    pub server: Option<String>,
    pub title: Option<String>,
}

/// `GET /` over plain HTTP and pull out the status, `Server:` header and `<title>`.
pub async fn http_info(ip: IpAddr, port: u16, wait: Duration) -> Option<HttpInfo> {
    let mut s = timeout(wait, TcpStream::connect(SocketAddr::new(ip, port)))
        .await
        .ok()?
        .ok()?;
    let host = match ip {
        IpAddr::V6(v6) => format!("[{v6}]"),
        v4 => v4.to_string(),
    };
    let req = format!(
        "GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: LanScope/{}\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    timeout(wait, s.write_all(req.as_bytes()))
        .await
        .ok()?
        .ok()?;

    let mut data = Vec::with_capacity(8192);
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + wait * 2;
    while data.len() < 32 * 1024 {
        match tokio::time::timeout_at(deadline, s.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
            Ok(Ok(n)) => data.extend_from_slice(&buf[..n]),
        }
        if find_ci(&data, b"</title>").is_some() {
            break;
        }
    }
    parse_http(&data)
}

pub fn parse_http(data: &[u8]) -> Option<HttpInfo> {
    let text = String::from_utf8_lossy(data);
    let mut lines = text.lines();
    let status_line = lines.next()?;
    if !status_line.starts_with("HTTP/") {
        return None;
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok());
    let mut info = HttpInfo {
        status,
        ..Default::default()
    };
    for line in lines.by_ref() {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("server") {
                info.server = Some(v.trim().to_string()).filter(|s| !s.is_empty());
            }
        }
    }
    if let Some(start) = find_ci(data, b"<title") {
        let after = &data[start..];
        if let Some(gt) = after.iter().position(|&b| b == b'>') {
            let body = &after[gt + 1..];
            let end = find_ci(body, b"</title>").unwrap_or(body.len().min(200));
            let title = decode_entities(String::from_utf8_lossy(&body[..end]).trim());
            let title: String = title.split_whitespace().collect::<Vec<_>>().join(" ");
            if !title.is_empty() {
                info.title = Some(title.chars().take(120).collect());
            }
        }
    }
    Some(info)
}

fn find_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

fn decode_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http() {
        let r = b"HTTP/1.1 200 OK\r\nServer: lighttpd/1.4\r\nContent-Type: text/html\r\n\r\n<html><head><TITLE>\n  Router &amp; Admin </TITLE></head>";
        let i = parse_http(r).unwrap();
        assert_eq!(i.status, Some(200));
        assert_eq!(i.server.as_deref(), Some("lighttpd/1.4"));
        assert_eq!(i.title.as_deref(), Some("Router & Admin"));
        assert!(parse_http(b"SSH-2.0-OpenSSH").is_none());
    }

    #[test]
    fn banner_cleanup() {
        assert_eq!(
            clean_line(b"SSH-2.0-OpenSSH_9.6\r\n").as_deref(),
            Some("SSH-2.0-OpenSSH_9.6")
        );
        assert_eq!(clean_line(b"\r\n"), None);
    }

    #[tokio::test]
    async fn http_against_local_server() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = [0u8; 1024];
            let _ = s.read(&mut b).await;
            s.write_all(b"HTTP/1.0 200 OK\r\nServer: test\r\n\r\n<title>Hello NAS</title>")
                .await
                .unwrap();
        });
        let i = http_info("127.0.0.1".parse().unwrap(), port, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(i.title.as_deref(), Some("Hello NAS"));
    }
}
