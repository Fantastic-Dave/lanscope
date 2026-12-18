//! Export results as CSV, JSON, TXT, XML, a SQLite database or a self-contained HTML report.

use crate::model::Host;
use std::io::Write;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Csv,
    Json,
    Html,
    Txt,
    Xml,
    Sqlite,
}

impl Format {
    pub const ALL: [Format; 6] = [
        Format::Csv,
        Format::Json,
        Format::Html,
        Format::Txt,
        Format::Xml,
        Format::Sqlite,
    ];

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
            Some("txt") => Format::Txt,
            Some("xml") => Format::Xml,
            Some("db") | Some("sqlite") | Some("sqlite3") => Format::Sqlite,
            _ => Format::Csv,
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Format::Csv => "csv",
            Format::Json => "json",
            Format::Html => "html",
            Format::Txt => "txt",
            Format::Xml => "xml",
            Format::Sqlite => "db",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Format::Csv => "CSV",
            Format::Json => "JSON",
            Format::Html => "HTML report",
            Format::Txt => "Plain text",
            Format::Xml => "XML",
            Format::Sqlite => "SQLite database",
        }
    }
}

pub fn write_file(path: &Path, hosts: &[Host]) -> anyhow::Result<()> {
    let format = Format::from_path(path);
    if format == Format::Sqlite {
        return write_sqlite(path, hosts);
    }
    let mut f = std::io::BufWriter::new(std::fs::File::create(path)?);
    write(&mut f, format, hosts)?;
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
        Format::Txt => write_txt(w, hosts),
        Format::Xml => write_xml(w, hosts),
        Format::Sqlite => anyhow::bail!("SQLite output needs a file name ending in .db"),
    }
}

const HEADERS: [&str; 27] = [
    "IP",
    "Status",
    "Found by",
    "Name",
    "New",
    "Comment",
    "DNS name",
    "NetBIOS name",
    "Workgroup",
    "User",
    "mDNS name",
    "MAC",
    "Vendor",
    "Type",
    "Device",
    "SNMP location",
    "IPv6",
    "RTT ms",
    "TTL",
    "OS hint",
    "Open ports",
    "Shares",
    "HTTP title",
    "HTTP server",
    "TLS certificate",
    "First seen",
    "IP conflict",
];

fn row(h: &Host) -> [String; 27] {
    let o = |s: &Option<String>| s.clone().unwrap_or_default();
    [
        h.ip.to_string(),
        if h.alive { "up" } else { "down" }.into(),
        h.found_by.map(|f| f.to_string()).unwrap_or_default(),
        h.display_name().unwrap_or_default().to_string(),
        if h.is_new { "yes" } else { "" }.into(),
        o(&h.comment),
        o(&h.hostname),
        o(&h.netbios_name),
        o(&h.workgroup),
        o(&h.netbios_user),
        o(&h.mdns_name),
        h.mac.map(|m| m.to_string()).unwrap_or_default(),
        o(&h.vendor),
        h.kind.map(|k| k.label().to_string()).unwrap_or_default(),
        h.device().unwrap_or_default(),
        h.snmp
            .as_ref()
            .and_then(|s| s.location.clone())
            .unwrap_or_default(),
        h.ipv6
            .iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join(" "),
        h.rtt_ms.map(|r| format!("{r:.1}")).unwrap_or_default(),
        h.ttl.map(|t| t.to_string()).unwrap_or_default(),
        o(&h.os_hint),
        h.ports_string(),
        h.shares_string(),
        o(&h.http_title),
        o(&h.http_server),
        h.tls
            .as_ref()
            .and_then(|t| t.subject.clone())
            .unwrap_or_default(),
        h.first_seen
            .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_default(),
        h.conflict_text().unwrap_or_default(),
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
tr.down td{{color:#9aa3b2}} tr.new td{{background:#fff8e1}} td.mono{{font-family:ui-monospace,Consolas,monospace;white-space:nowrap}}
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
        let class = match (h.alive, h.is_new) {
            (false, _) => "down",
            (true, true) => "new",
            (true, false) => "up",
        };
        write!(w, "<tr class=\"{class}\">")?;
        for (i, c) in cells.iter().enumerate() {
            let class = if matches!(i, 0 | 11) {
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

/// Fixed-width text table of the most useful columns.
fn write_txt<W: Write>(w: &mut W, hosts: &[Host]) -> anyhow::Result<()> {
    // IP, Name, MAC, Vendor, Type, Open ports, Shares, Web
    let pick = [0usize, 3, 11, 12, 13, 20, 21, 22];
    let rows: Vec<Vec<String>> = hosts
        .iter()
        .map(|h| {
            let r = row(h);
            pick.iter().map(|&i| r[i].clone()).collect()
        })
        .collect();
    let headers: Vec<String> = pick.iter().map(|&i| HEADERS[i].to_string()).collect();
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for r in &rows {
        for (i, c) in r.iter().enumerate() {
            widths[i] = widths[i].max(c.chars().count().min(48));
        }
    }
    let line = |cells: &[String]| -> String {
        cells
            .iter()
            .zip(&widths)
            .map(|(c, w)| {
                let c: String = c.chars().take(*w).collect();
                format!("{c:<w$}", w = *w)
            })
            .collect::<Vec<_>>()
            .join("  ")
            .trim_end()
            .to_string()
    };
    writeln!(
        w,
        "LanScope scan — {} — {} of {} hosts up",
        chrono::Local::now().format("%Y-%m-%d %H:%M"),
        hosts.iter().filter(|h| h.alive).count(),
        hosts.len()
    )?;
    writeln!(w)?;
    writeln!(w, "{}", line(&headers))?;
    writeln!(
        w,
        "{}",
        widths
            .iter()
            .map(|n| "-".repeat(*n))
            .collect::<Vec<_>>()
            .join("  ")
    )?;
    for r in rows {
        writeln!(w, "{}", line(&r))?;
    }
    Ok(())
}

fn xml_escape(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\t')
        .collect::<String>()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn write_xml<W: Write>(w: &mut W, hosts: &[Host]) -> anyhow::Result<()> {
    writeln!(w, r#"<?xml version="1.0" encoding="UTF-8"?>"#)?;
    writeln!(
        w,
        r#"<lanscope version="{}" generated="{}">"#,
        env!("CARGO_PKG_VERSION"),
        chrono::Local::now().to_rfc3339()
    )?;
    for h in hosts {
        writeln!(
            w,
            r#"  <host ip="{}" status="{}"{}>"#,
            h.ip,
            if h.alive { "up" } else { "down" },
            if h.is_new { r#" new="true""# } else { "" }
        )?;
        let r = row(h);
        for (i, name) in HEADERS.iter().enumerate() {
            // Ports and shares get structured elements below.
            if matches!(i, 0 | 1 | 4 | 20 | 21) || r[i].is_empty() {
                continue;
            }
            let tag: String = name
                .split_whitespace()
                .enumerate()
                .map(|(j, word)| {
                    if j == 0 {
                        word.to_ascii_lowercase()
                    } else {
                        let mut c = word.chars();
                        c.next()
                            .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
                            .unwrap_or_default()
                    }
                })
                .collect();
            writeln!(w, "    <{tag}>{}</{tag}>", xml_escape(&r[i]))?;
        }
        if !h.open_ports.is_empty() {
            writeln!(w, "    <ports>")?;
            for p in &h.open_ports {
                write!(
                    w,
                    r#"      <port number="{}" service="{}""#,
                    p.port,
                    xml_escape(&p.service)
                )?;
                match &p.banner {
                    Some(b) => writeln!(w, ">{}</port>", xml_escape(b))?,
                    None => writeln!(w, "/>")?,
                }
            }
            writeln!(w, "    </ports>")?;
        }
        if !h.shares.is_empty() {
            writeln!(w, "    <shares>")?;
            for s in &h.shares {
                writeln!(
                    w,
                    r#"      <share name="{}" type="{:?}" comment="{}"/>"#,
                    xml_escape(&s.name),
                    s.kind,
                    xml_escape(s.comment.as_deref().unwrap_or(""))
                )?;
            }
            writeln!(w, "    </shares>")?;
        }
        writeln!(w, "  </host>")?;
    }
    writeln!(w, "</lanscope>")?;
    Ok(())
}

/// A SQLite database with `hosts`, `ports` and `shares` tables (replaces the file).
fn write_sqlite(path: &Path, hosts: &[Host]) -> anyhow::Result<()> {
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    let mut db = rusqlite::Connection::open(path)?;
    let cols: Vec<String> = HEADERS
        .iter()
        .map(|h| h.to_lowercase().replace(' ', "_"))
        .collect();
    db.execute_batch(&format!(
        "CREATE TABLE hosts ({}, json TEXT NOT NULL);
         CREATE TABLE ports (ip TEXT NOT NULL, port INTEGER NOT NULL, service TEXT, banner TEXT);
         CREATE TABLE shares (ip TEXT NOT NULL, name TEXT NOT NULL, kind TEXT, comment TEXT);
         CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);",
        cols.iter()
            .map(|c| format!("\"{c}\" TEXT"))
            .collect::<Vec<_>>()
            .join(", ")
    ))?;
    let tx = db.transaction()?;
    {
        let placeholders = vec!["?"; cols.len() + 1].join(",");
        let mut ins = tx.prepare(&format!("INSERT INTO hosts VALUES ({placeholders})"))?;
        let mut port = tx.prepare("INSERT INTO ports VALUES (?,?,?,?)")?;
        let mut share = tx.prepare("INSERT INTO shares VALUES (?,?,?,?)")?;
        for h in hosts {
            let mut values: Vec<String> = row(h).into();
            values.push(serde_json::to_string(h)?);
            ins.execute(rusqlite::params_from_iter(values.iter()))?;
            for p in &h.open_ports {
                port.execute(rusqlite::params![
                    h.ip.to_string(),
                    p.port,
                    p.service,
                    p.banner
                ])?;
            }
            for s in &h.shares {
                share.execute(rusqlite::params![
                    h.ip.to_string(),
                    s.name,
                    format!("{:?}", s.kind).to_lowercase(),
                    s.comment
                ])?;
            }
        }
        tx.execute(
            "INSERT INTO meta VALUES ('generated', ?), ('version', ?)",
            rusqlite::params![chrono::Local::now().to_rfc3339(), env!("CARGO_PKG_VERSION")],
        )?;
    }
    tx.commit()?;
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
    fn txt_and_xml() {
        let mut out = Vec::new();
        write(&mut out, Format::Txt, &sample()).unwrap();
        let t = String::from_utf8(out).unwrap();
        assert!(t.contains("IP") && t.contains("192.168.1.5") && t.contains("22/ssh"));

        let mut hosts = sample();
        hosts[0].http_title = Some("A & B <x>".into());
        let mut out = Vec::new();
        write(&mut out, Format::Xml, &hosts).unwrap();
        let x = String::from_utf8(out).unwrap();
        assert!(x.contains(r#"<host ip="192.168.1.5" status="up">"#));
        assert!(x.contains("<httpTitle>A &amp; B &lt;x&gt;</httpTitle>"));
        assert!(x.contains(r#"<port number="22" service="ssh"/>"#));
        assert!(x.trim_end().ends_with("</lanscope>"));
    }

    #[test]
    fn sqlite_roundtrip() {
        let path = std::env::temp_dir().join(format!("lanscope-{}.db", std::process::id()));
        write_file(&path, &sample()).unwrap();
        write_file(&path, &sample()).unwrap(); // overwrites cleanly
        let db = rusqlite::Connection::open(&path).unwrap();
        let (ip, json): (String, String) = db
            .query_row("SELECT ip, json FROM hosts", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(ip, "192.168.1.5");
        let back: Host = serde_json::from_str(&json).unwrap();
        assert_eq!(back, sample()[0]);
        let ports: i64 = db
            .query_row("SELECT COUNT(*) FROM ports WHERE port = 22", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(ports, 1);
        drop(db);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn format_from_ext() {
        assert_eq!(Format::from_path(Path::new("a.JSON")), Format::Json);
        assert_eq!(Format::from_path(Path::new("a.htm")), Format::Html);
        assert_eq!(Format::from_path(Path::new("a")), Format::Csv);
        assert_eq!(Format::from_path(Path::new("scan.sqlite")), Format::Sqlite);
        assert_eq!(Format::from_path(Path::new("scan.XML")), Format::Xml);
    }
}
