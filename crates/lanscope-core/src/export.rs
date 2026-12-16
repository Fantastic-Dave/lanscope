//! Export results as CSV, JSON or a self-contained HTML report.

use crate::model::Host;
use std::io::Write;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Csv,
    Json,
    Html,
}

impl Format {
    /// Pick a format from a file extension (defaults to CSV).
    pub fn from_path(path: &Path) -> Format {
        match path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("json") => Format::Json,
            Some("html") | Some("htm") => Format::Html,
            _ => Format::Csv,
        }
    }
}

pub fn write_file(path: &Path, hosts: &[Host]) -> anyhow::Result<()> {
    let mut f = std::io::BufWriter::new(std::fs::File::create(path)?);
    write(&mut f, Format::from_path(path), hosts)?;
    f.flush()?;
    Ok(())
}

pub fn write<W: Write>(w: &mut W, format: Format, hosts: &[Host]) -> anyhow::Result<()> {
    match format {
        Format::Csv => write_csv(w, hosts),
        Format::Json => {
            serde_json::to_writer_pretty(&mut *w, hosts)?;
            writeln!(w)?;
            Ok(())
        }
        Format::Html => write_html(w, hosts),
    }
}

const HEADERS: [&str; 15] = [
    "IP",
    "Status",
    "Found by",
    "Hostname",
    "NetBIOS name",
    "Workgroup",
    "User",
    "MAC",
    "Vendor",
    "RTT ms",
    "TTL",
    "OS hint",
    "Open ports",
    "HTTP title",
    "HTTP server",
];

fn row(h: &Host) -> [String; 15] {
    let o = |s: &Option<String>| s.clone().unwrap_or_default();
    [
        h.ip.to_string(),
        if h.alive { "up" } else { "down" }.into(),
        h.found_by.map(|f| f.to_string()).unwrap_or_default(),
        o(&h.hostname),
        o(&h.netbios_name),
        o(&h.workgroup),
        o(&h.netbios_user),
        h.mac.map(|m| m.to_string()).unwrap_or_default(),
        o(&h.vendor),
        h.rtt_ms.map(|r| format!("{r:.1}")).unwrap_or_default(),
        h.ttl.map(|t| t.to_string()).unwrap_or_default(),
        o(&h.os_hint),
        h.ports_string(),
        o(&h.http_title),
        o(&h.http_server),
    ]
}

fn write_csv<W: Write>(w: &mut W, hosts: &[Host]) -> anyhow::Result<()> {
    let mut c = csv::Writer::from_writer(w);
    c.write_record(HEADERS)?;
    for h in hosts {
        c.write_record(row(h))?;
    }
    c.flush()?;
    Ok(())
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn write_html<W: Write>(w: &mut W, hosts: &[Host]) -> anyhow::Result<()> {
    let alive = hosts.iter().filter(|h| h.alive).count();
    writeln!(
        w,
        r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LanScope report</title>
<style>
body{{font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;margin:2rem;color:#1d2433;background:#fafbfc}}
h1{{font-size:1.4rem;margin:0 0 .25rem}} p.meta{{color:#5b6475;margin:0 0 1.25rem}}
table{{border-collapse:collapse;width:100%;background:#fff;box-shadow:0 1px 2px #0001}}
th,td{{padding:.45rem .6rem;border-bottom:1px solid #e6e9ef;text-align:left;vertical-align:top}}
th{{background:#f1f3f7;font-weight:600;position:sticky;top:0}}
tr.down td{{color:#9aa3b2}} td.mono{{font-family:ui-monospace,Consolas,monospace;white-space:nowrap}}
</style></head><body>
<h1>LanScope network report</h1>
<p class="meta">Generated {} · {} of {} addresses up</p>
<table><thead><tr>"#,
        chrono::Local::now().format("%Y-%m-%d %H:%M"),
        alive,
        hosts.len()
    )?;
    for hd in HEADERS {
        write!(w, "<th>{}</th>", esc(hd))?;
    }
    writeln!(w, "</tr></thead><tbody>")?;
    for h in hosts {
        let cells = row(h);
        write!(w, "<tr class=\"{}\">", if h.alive { "up" } else { "down" })?;
        for (i, c) in cells.iter().enumerate() {
            let class = if matches!(i, 0 | 7) {
                " class=\"mono\""
            } else {
                ""
            };
            write!(w, "<td{class}>{}</td>", esc(c))?;
        }
        writeln!(w, "</tr>")?;
    }
    writeln!(w, "</tbody></table></body></html>")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FoundBy, OpenPort};

    fn sample() -> Vec<Host> {
        let mut h = Host::new("192.168.1.5".parse().unwrap());
        h.alive = true;
        h.found_by = Some(FoundBy::Icmp);
        h.hostname = Some("nas, \"home\"".into());
        h.set_mac("00:11:32:aa:bb:cc".parse().unwrap());
        h.open_ports = vec![OpenPort {
            port: 22,
            service: "ssh".into(),
            banner: None,
        }];
        vec![h]
    }

    #[test]
    fn csv_quotes() {
        let mut out = Vec::new();
        write(&mut out, Format::Csv, &sample()).unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(s.starts_with("IP,Status"));
        assert!(s.contains("\"nas, \"\"home\"\"\""));
        assert!(s.contains("22/ssh"));
    }

    #[test]
    fn json_roundtrip() {
        let mut out = Vec::new();
        write(&mut out, Format::Json, &sample()).unwrap();
        let back: Vec<Host> = serde_json::from_slice(&out).unwrap();
        assert_eq!(back, sample());
    }

    #[test]
    fn html_escapes() {
        let mut out = Vec::new();
        let mut hosts = sample();
        hosts[0].http_title = Some("<script>".into());
        write(&mut out, Format::Html, &hosts).unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("&lt;script&gt;") && !s.contains("<script>"));
    }

    #[test]
    fn format_from_ext() {
        assert_eq!(Format::from_path(Path::new("a.JSON")), Format::Json);
        assert_eq!(Format::from_path(Path::new("a.htm")), Format::Html);
        assert_eq!(Format::from_path(Path::new("a")), Format::Csv);
    }
}
