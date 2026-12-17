//! Continuous latency monitoring: round-trip time, packet loss and jitter.

use crate::ports::{tcp_connect, TcpState};
use serde::Serialize;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use surge_ping::{Client, Config, PingIdentifier, PingSequence, ICMP};

/// How samples are taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Method {
    Icmp,
    Tcp(u16),
}

impl std::fmt::Display for Method {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Method::Icmp => f.write_str("ICMP ping"),
            Method::Tcp(p) => write!(f, "TCP port {p}"),
        }
    }
}

/// Sends one probe at a time to a single host: ICMP when possible, otherwise a TCP
/// connect (an answering RST counts as a reply).
pub struct Pinger {
    ip: IpAddr,
    timeout: Duration,
    method: Method,
    client: Option<Client>,
    seq: u16,
}

impl Pinger {
    /// `tcp_port` is used if ICMP is unavailable (no permission). Must be called inside a
    /// Tokio runtime.
    pub fn new(ip: IpAddr, tcp_port: Option<u16>, timeout: Duration) -> Self {
        let kind = if ip.is_ipv4() { ICMP::V4 } else { ICMP::V6 };
        let windows_v4 = cfg!(windows) && ip.is_ipv4();
        let client = if windows_v4 {
            None
        } else {
            Client::new(&Config::builder().kind(kind).build()).ok()
        };
        let method = if client.is_some() || windows_v4 {
            Method::Icmp
        } else {
            Method::Tcp(tcp_port.unwrap_or(80))
        };
        Pinger {
            ip,
            timeout,
            method,
            client,
            seq: 0,
        }
    }

    pub fn method(&self) -> Method {
        self.method
    }

    /// One probe; `None` means lost.
    pub async fn ping(&mut self) -> Option<Duration> {
        self.seq = self.seq.wrapping_add(1);
        match self.method {
            Method::Tcp(port) => {
                let t = Instant::now();
                match tcp_connect(self.ip, port, self.timeout).await {
                    TcpState::Silent => None,
                    _ => Some(t.elapsed()),
                }
            }
            Method::Icmp => {
                #[cfg(windows)]
                if let IpAddr::V4(v4) = self.ip {
                    let wait = self.timeout;
                    return tokio::task::spawn_blocking(move || crate::winping::ping(v4, wait))
                        .await
                        .ok()
                        .flatten()
                        .map(|(rtt, _)| rtt);
                }
                let client = self.client.as_ref()?;
                let ident = PingIdentifier((std::process::id() as u16) ^ 0x4c53);
                let mut pinger = client.pinger(self.ip, ident).await;
                pinger.timeout(self.timeout);
                pinger
                    .ping(PingSequence(self.seq), &[0x4C; 32])
                    .await
                    .ok()
                    .map(|(_, rtt)| rtt)
            }
        }
    }
}

/// Running statistics over all probes, plus a window of recent samples for charts.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Stats {
    pub sent: u32,
    pub received: u32,
    pub min_ms: Option<f64>,
    pub max_ms: Option<f64>,
    sum_ms: f64,
    /// RFC 3550 smoothed inter-arrival jitter, in ms.
    pub jitter_ms: f64,
    pub last_ms: Option<f64>,
    /// Most recent samples (`None` = lost), oldest first.
    pub recent: VecDeque<Option<f64>>,
}

impl Stats {
    pub const WINDOW: usize = 300;

    pub fn record(&mut self, rtt: Option<Duration>) {
        self.sent += 1;
        let ms = rtt.map(|d| d.as_secs_f64() * 1000.0);
        if let Some(v) = ms {
            self.received += 1;
            self.sum_ms += v;
            self.min_ms = Some(self.min_ms.map_or(v, |m| m.min(v)));
            self.max_ms = Some(self.max_ms.map_or(v, |m| m.max(v)));
            if let Some(prev) = self.last_ms {
                self.jitter_ms += ((v - prev).abs() - self.jitter_ms) / 16.0;
            }
            self.last_ms = Some(v);
        }
        self.recent.push_back(ms);
        while self.recent.len() > Self::WINDOW {
            self.recent.pop_front();
        }
    }

    pub fn loss_pct(&self) -> f64 {
        if self.sent == 0 {
            0.0
        } else {
            100.0 * (self.sent - self.received) as f64 / self.sent as f64
        }
    }

    pub fn avg_ms(&self) -> Option<f64> {
        (self.received > 0).then(|| self.sum_ms / self.received as f64)
    }

    /// Plain-language verdict for voice/video/gaming use.
    pub fn quality(&self) -> &'static str {
        if self.sent < 3 {
            return "measuring…";
        }
        if self.received == 0 {
            return "down";
        }
        let loss = self.loss_pct();
        let avg = self.avg_ms().unwrap_or(0.0);
        let j = self.jitter_ms;
        if loss >= 10.0 || avg > 300.0 || j > 60.0 {
            "poor"
        } else if loss >= 3.0 || avg > 150.0 || j > 30.0 {
            "fair"
        } else if loss > 0.0 || avg > 50.0 || j > 10.0 {
            "good"
        } else {
            "excellent"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats() {
        let mut s = Stats::default();
        for ms in [10, 12, 10, 14] {
            s.record(Some(Duration::from_millis(ms)));
        }
        s.record(None);
        assert_eq!(s.sent, 5);
        assert_eq!(s.received, 4);
        assert!((s.loss_pct() - 20.0).abs() < 1e-9);
        assert_eq!(s.min_ms, Some(10.0));
        assert_eq!(s.max_ms, Some(14.0));
        assert!((s.avg_ms().unwrap() - 11.5).abs() < 1e-9);
        assert!(s.jitter_ms > 0.0 && s.jitter_ms < 4.0);
        assert_eq!(s.quality(), "poor"); // 20% loss
        assert_eq!(s.recent.len(), 5);
    }

    #[tokio::test]
    async fn tcp_pinger_against_listener() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let mut p = Pinger {
            ip: "127.0.0.1".parse().unwrap(),
            timeout: Duration::from_secs(1),
            method: Method::Tcp(port),
            client: None,
            seq: 0,
        };
        assert!(p.ping().await.is_some());
        assert_eq!(p.method().to_string(), format!("TCP port {port}"));
    }
}
