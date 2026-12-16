//! Light-weight application probes: banners, HTTP/HTTPS page titles and TLS certificates.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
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
        80 | 81 | 3000 | 5000 | 8000 | 8008 | 8080 | 8081 | 8123 | 8888 | 9000 | 9090
    )
}

/// Ports that normally speak HTTPS.
pub fn is_https_port(port: u16) -> bool {
    matches!(port, 443 | 4443 | 5001 | 8006 | 8443 | 9443 | 10443)
}

/// Read whatever the server says first, as one printable line.
pub async fn grab_banner(ip: IpAddr, port: u16, wait: Duration) -> Option<String> {
    let mut s = connect(ip, port, wait).await?;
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

async fn connect(ip: IpAddr, port: u16, wait: Duration) -> Option<TcpStream> {
    timeout(wait, TcpStream::connect(SocketAddr::new(ip, port)))
        .await
        .ok()?
        .ok()
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct HttpInfo {
    pub status: Option<u16>,
    pub server: Option<String>,
    pub title: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CertInfo {
    /// Subject common name (or first DNS name).
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub dns_names: Vec<String>,
    /// Expiry, `YYYY-MM-DD`.
    pub expires: Option<String>,
    pub self_signed: bool,
}

fn host_header(ip: IpAddr) -> String {
    match ip {
        IpAddr::V6(v6) => format!("[{v6}]"),
        v4 => v4.to_string(),
    }
}

/// Send `GET path` with HTTP/1.0 (so no chunked encoding) and read up to `limit` bytes.
async fn fetch<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    ip: IpAddr,
    path: &str,
    wait: Duration,
    limit: usize,
    stop_at_title: bool,
) -> Option<Vec<u8>> {
    let req = format!(
        "GET {path} HTTP/1.0\r\nHost: {}\r\nUser-Agent: LanScope/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        host_header(ip),
        env!("CARGO_PKG_VERSION")
    );
    timeout(wait, s.write_all(req.as_bytes()))
        .await
        .ok()?
        .ok()?;
    let mut data = Vec::with_capacity(8192);
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + wait * 2;
    while data.len() < limit {
        match tokio::time::timeout_at(deadline, s.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
            Ok(Ok(n)) => data.extend_from_slice(&buf[..n]),
        }
        if stop_at_title && find_ci(&data, b"</title>").is_some() {
            break;
        }
    }
    (!data.is_empty()).then_some(data)
}

/// `GET /` over plain HTTP: status, `Server:` header and `<title>`.
pub async fn http_info(ip: IpAddr, port: u16, wait: Duration) -> Option<HttpInfo> {
    let mut s = connect(ip, port, wait).await?;
    let data = fetch(&mut s, ip, "/", wait, 32 * 1024, true).await?;
    parse_http(&data)
}

/// Plain-HTTP GET returning the body when the status is 2xx (used for UPnP XML).
pub async fn http_get(ip: IpAddr, port: u16, path: &str, wait: Duration) -> Option<String> {
    let mut s = connect(ip, port, wait).await?;
    let data = fetch(&mut s, ip, path, wait, 256 * 1024, false).await?;
    let text = String::from_utf8_lossy(&data);
    let status: u16 = text.split_whitespace().nth(1)?.parse().ok()?;
    if !(200..300).contains(&status) {
        return None;
    }
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b)?;
    Some(body.to_string())
}

/// `GET /` over TLS. Certificates are *not* validated: we only want to read the page
/// title and certificate names of LAN devices, which are almost always self-signed.
/// Nothing but a plain `GET /` is ever sent over these connections.
pub async fn https_info(
    ip: IpAddr,
    port: u16,
    wait: Duration,
) -> Option<(Option<HttpInfo>, Option<CertInfo>)> {
    let tcp = connect(ip, port, wait).await?;
    let server_name = rustls::pki_types::ServerName::IpAddress(ip.into());
    let mut tls = timeout(wait * 2, tls_connector().connect(server_name, tcp))
        .await
        .ok()?
        .ok()?;
    let cert = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .and_then(|der| parse_cert(der.as_ref()));
    let http = fetch(&mut tls, ip, "/", wait, 32 * 1024, true)
        .await
        .and_then(|d| parse_http(&d));
    Some((http, cert))
}

fn tls_connector() -> tokio_rustls::TlsConnector {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    let config = CONFIG.get_or_init(|| {
        // `ring` keeps builds free of C/CMake toolchains on Windows. Its lack of
        // post-quantum key exchange is irrelevant for reading LAN device titles.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("ring supports the default TLS versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
            .with_no_client_auth();
        Arc::new(cfg)
    });
    tokio_rustls::TlsConnector::from(config.clone())
}

/// Accepts any certificate. Used only to *inspect* devices; nothing sensitive is sent.
#[derive(Debug)]
struct AcceptAnyCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub fn parse_cert(der: &[u8]) -> Option<CertInfo> {
    use x509_parser::prelude::*;
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let cn = |name: &X509Name<'_>| {
        name.iter_common_name()
            .next()
            .and_then(|a| a.as_str().ok())
            .or_else(|| {
                name.iter_organization()
                    .next()
                    .and_then(|a| a.as_str().ok())
            })
            .map(str::to_string)
    };
    let mut dns_names: Vec<String> = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .filter_map(|g| match g {
                    GeneralName::DNSName(d) => Some(d.to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    dns_names.truncate(8);
    let subject = cn(cert.subject()).or_else(|| dns_names.first().cloned());
    let issuer = cn(cert.issuer());
    let expires = chrono::DateTime::from_timestamp(cert.validity().not_after.timestamp(), 0)
        .map(|d| d.format("%Y-%m-%d").to_string());
    Some(CertInfo {
        self_signed: cert.subject() == cert.issuer(),
        subject,
        issuer,
        dns_names,
        expires,
    })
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
            for _ in 0..2 {
                let (mut s, _) = l.accept().await.unwrap();
                let mut b = [0u8; 1024];
                let _ = s.read(&mut b).await;
                s.write_all(b"HTTP/1.0 200 OK\r\nServer: test\r\n\r\n<title>Hello NAS</title>")
                    .await
                    .unwrap();
            }
        });
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let i = http_info(ip, port, Duration::from_secs(2)).await.unwrap();
        assert_eq!(i.title.as_deref(), Some("Hello NAS"));
        let body = http_get(ip, port, "/desc.xml", Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(body, "<title>Hello NAS</title>");
    }
}
