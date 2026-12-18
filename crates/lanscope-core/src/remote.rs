//! Remote queries with saved credentials: SSH (Linux, macOS, NAS, routers) and
//! WMI/CIM via PowerShell (Windows).
//!
//! SSH host keys are trusted on first use, like OpenSSH: the first key seen for an
//! address is remembered in `known_hosts` in LanScope's data folder, and a different key
//! later is refused.

use crate::credentials::{Kind, Profile, Secrets};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// What a remote query found out about a machine.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RemoteInfo {
    /// "SSH" or "WMI".
    pub method: String,
    pub hostname: Option<String>,
    pub os: Option<String>,
    pub kernel: Option<String>,
    pub uptime: Option<String>,
    pub cpu: Option<String>,
    pub cores: Option<u32>,
    pub memory: Option<String>,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub users: Vec<String>,
    pub disks: Vec<String>,
}

impl RemoteInfo {
    /// (label, value) rows for display.
    pub fn rows(&self) -> Vec<(&'static str, String)> {
        let mut v = Vec::new();
        let mut add = |k: &'static str, x: &Option<String>| {
            if let Some(s) = x.as_ref().filter(|s| !s.trim().is_empty()) {
                v.push((k, s.trim().to_string()));
            }
        };
        add("Host name", &self.hostname);
        add("Operating system", &self.os);
        add("Kernel / build", &self.kernel);
        add("Uptime", &self.uptime);
        add("Model", &self.model);
        add("Serial number", &self.serial);
        add("CPU", &self.cpu);
        add("Cores", &self.cores.map(|c| c.to_string()));
        add("Memory", &self.memory);
        if !self.users.is_empty() {
            v.push(("Signed-in users", self.users.join(", ")));
        }
        for d in &self.disks {
            v.push(("Disk", d.clone()));
        }
        v
    }
}

fn gib(bytes: f64) -> String {
    format!("{:.1} GiB", bytes / 1_073_741_824.0)
}

fn data_dir() -> Option<PathBuf> {
    std::env::var_os("LANSCOPE_DATA_DIR")
        .map(PathBuf::from)
        .or_else(|| dirs::data_dir().map(|d| d.join("LanScope")))
}

// ═══ SSH ═════════════════════════════════════════════════════════════════════

/// Script that works on Linux, macOS, BSD and most NAS firmware (POSIX sh).
pub const SSH_INFO_SCRIPT: &str = r#"echo @@hostname; hostname 2>/dev/null
echo @@os; if [ -r /etc/os-release ]; then . /etc/os-release; echo "$PRETTY_NAME"; elif command -v sw_vers >/dev/null 2>&1; then echo "$(sw_vers -productName) $(sw_vers -productVersion)"; else uname -s; fi
echo @@kernel; uname -srm
echo @@uptime; uptime
echo @@cpu; grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2 || sysctl -n machdep.cpu.brand_string 2>/dev/null
echo @@cores; nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null
echo @@memory; awk '/^MemTotal:/{print $2*1024}' /proc/meminfo 2>/dev/null || sysctl -n hw.memsize 2>/dev/null
echo @@model; cat /sys/devices/virtual/dmi/id/sys_vendor /sys/devices/virtual/dmi/id/product_name 2>/dev/null | tr '\n' ' '; echo
echo @@disks; df -hP 2>/dev/null | awk 'NR>1 && $1 !~ /^(tmpfs|devtmpfs|overlay|udev|none|shm|run)$/ {print $6" "$2" total, "$4" free ("$5" used)"}'
echo @@users; who 2>/dev/null | awk '{print $1}' | sort -u
"#;

pub fn parse_ssh_info(out: &str) -> RemoteInfo {
    let mut info = RemoteInfo {
        method: "SSH".into(),
        ..Default::default()
    };
    let mut section = "";
    let mut lines: Vec<(&str, &str)> = Vec::new();
    for line in out.lines() {
        if let Some(name) = line.strip_prefix("@@") {
            section = name.trim();
        } else if !line.trim().is_empty() {
            lines.push((section, line));
        }
    }
    let first = |s: &str| {
        lines
            .iter()
            .find(|(k, _)| *k == s)
            .map(|(_, v)| v.trim().to_string())
    };
    info.hostname = first("hostname");
    info.os = first("os");
    info.kernel = first("kernel");
    info.cpu = first("cpu");
    info.cores = first("cores").and_then(|c| c.parse().ok());
    info.memory = first("memory").and_then(|m| m.parse::<f64>().ok()).map(gib);
    info.model = first("model").filter(|m| !m.trim().is_empty());
    info.uptime = first("uptime").map(|u| {
        // " 10:22:01 up 12 days,  3:04,  2 users,  load average: …" → "12 days, 3:04"
        u.split_once(" up ")
            .map(|(_, rest)| {
                rest.split(',')
                    .take_while(|p| !p.contains("user") && !p.contains("load"))
                    .map(str::trim)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or(u)
    });
    info.disks = lines
        .iter()
        .filter(|(k, _)| *k == "disks")
        .map(|(_, v)| v.trim().to_string())
        .collect();
    info.users = lines
        .iter()
        .filter(|(k, _)| *k == "users")
        .map(|(_, v)| v.trim().to_string())
        .collect();
    info
}

struct TofuClient {
    known: Option<String>,
    seen: Arc<Mutex<Option<String>>>,
}

impl russh::client::Handler for TofuClient {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let presented = match key {
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => key.to_openssh().ok(),
            russh::keys::PublicKeyOrCertificate::Certificate(c) => {
                russh::keys::PublicKey::from(c.public_key().clone())
                    .to_openssh()
                    .ok()
            }
        };
        let Some(presented) = presented else {
            return Ok(false);
        };
        *self.seen.lock().unwrap() = Some(presented.clone());
        Ok(match &self.known {
            Some(k) => *k == presented,
            None => true, // first use: remembered after a successful login
        })
    }
}

fn known_hosts_path() -> Option<PathBuf> {
    data_dir().map(|d| d.join("known_hosts"))
}

fn known_key(host: &str) -> Option<String> {
    let text = std::fs::read_to_string(known_hosts_path()?).ok()?;
    text.lines()
        .find_map(|l| l.strip_prefix(&format!("{host} ")).map(str::to_string))
}

fn remember_key(host: &str, key: &str) -> Result<()> {
    let Some(path) = known_hosts_path() else {
        return Ok(());
    };
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut text = std::fs::read_to_string(&path).unwrap_or_default();
    text.push_str(&format!("{host} {key}\n"));
    std::fs::write(&path, text)?;
    Ok(())
}

/// Forget the remembered SSH host key of `host` (after a legitimate reinstall).
pub fn forget_host_key(host: &str) -> Result<bool> {
    let Some(path) = known_hosts_path() else {
        return Ok(false);
    };
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Ok(false);
    };
    let prefix = format!("{host} ");
    let kept: Vec<&str> = text.lines().filter(|l| !l.starts_with(&prefix)).collect();
    let removed = kept.len() != text.lines().count();
    std::fs::write(
        &path,
        kept.join("\n") + if kept.is_empty() { "" } else { "\n" },
    )?;
    Ok(removed)
}

/// Run one command over SSH. Returns combined stdout/stderr and the exit status.
pub async fn ssh_run(
    ip: IpAddr,
    profile: &Profile,
    secrets: &Secrets,
    command: &str,
    timeout: Duration,
) -> Result<(String, Option<u32>)> {
    if profile.kind != Kind::Ssh {
        bail!("'{}' is not an SSH credential", profile.name);
    }
    if profile.username.is_empty() {
        bail!("the SSH credential '{}' has no user name", profile.name);
    }
    let host = match profile.port {
        22 => ip.to_string(),
        p => format!("[{ip}]:{p}"),
    };
    let seen = Arc::new(Mutex::new(None));
    let handler = TofuClient {
        known: known_key(&host),
        seen: seen.clone(),
    };
    let had_key = handler.known.is_some();
    let config = Arc::new(russh::client::Config {
        inactivity_timeout: Some(timeout),
        ..Default::default()
    });

    let work = async {
        let mut session = match russh::client::connect(config, (ip, profile.port), handler).await {
            Ok(s) => s,
            Err(russh::Error::UnknownKey) => bail!(
                "the SSH host key of {host} has CHANGED since it was first seen. This can mean \
                 the device was reinstalled — or that someone is intercepting the connection. \
                 If you trust the change, run `lanscope query --forget-host-key {ip}`"
            ),
            Err(e) => return Err(anyhow!("SSH connection to {host} failed: {e}")),
        };
        let ok = match &profile.key_file {
            Some(path) => {
                let key = russh::keys::load_secret_key(path, secrets.password.as_deref())
                    .with_context(|| format!("loading SSH key {}", path.display()))?;
                let hash = session.best_supported_rsa_hash().await?.flatten();
                session
                    .authenticate_publickey(
                        profile.username.clone(),
                        russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key), hash),
                    )
                    .await?
                    .success()
            }
            None => session
                .authenticate_password(
                    profile.username.clone(),
                    secrets.password.clone().unwrap_or_default(),
                )
                .await?
                .success(),
        };
        if !ok {
            bail!(
                "SSH login to {host} as '{}' was refused (wrong password or key)",
                profile.username
            );
        }
        if !had_key {
            if let Some(k) = seen.lock().unwrap().clone() {
                let _ = remember_key(&host, &k);
            }
        }
        let mut channel = session.channel_open_session().await?;
        channel.exec(true, command).await?;
        let mut out = Vec::new();
        let mut code = None;
        while let Some(msg) = channel.wait().await {
            match msg {
                russh::ChannelMsg::Data { data } => out.extend_from_slice(&data),
                russh::ChannelMsg::ExtendedData { data, .. } => out.extend_from_slice(&data),
                russh::ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
                _ => {}
            }
            if out.len() > 4 * 1024 * 1024 {
                break;
            }
        }
        let _ = session
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await;
        Ok((String::from_utf8_lossy(&out).into_owned(), code))
    };
    tokio::time::timeout(timeout * 3, work)
        .await
        .map_err(|_| anyhow!("SSH to {host} timed out"))?
}

pub async fn ssh_info(ip: IpAddr, profile: &Profile, secrets: &Secrets) -> Result<RemoteInfo> {
    let (out, _) = ssh_run(
        ip,
        profile,
        secrets,
        SSH_INFO_SCRIPT,
        Duration::from_secs(10),
    )
    .await?;
    Ok(parse_ssh_info(&out))
}

// ═══ WMI / CIM via PowerShell (Windows) ══════════════════════════════════════

/// Reads OS, hardware, disks and the signed-in user over CIM (WS-Man, then DCOM).
/// Target, user name and password come from environment variables, never the command line.
pub const WMI_SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$target = $env:LANSCOPE_TARGET
$isLocal = @('127.0.0.1', '::1', 'localhost', $env:COMPUTERNAME) -contains $target
$s = $null
if (-not ($isLocal -and -not $env:LANSCOPE_USER)) {
  $p = @{ ComputerName = $target; OperationTimeoutSec = 15 }
  if ($env:LANSCOPE_USER) {
    $pw = ConvertTo-SecureString $env:LANSCOPE_PASS -AsPlainText -Force
    $p.Credential = New-Object System.Management.Automation.PSCredential($env:LANSCOPE_USER, $pw)
  }
  try { $s = New-CimSession @p }
  catch { $s = New-CimSession @p -SessionOption (New-CimSessionOption -Protocol Dcom) }
}
function Q($class, $filter) {
  $a = @{ ClassName = $class }
  if ($filter) { $a.Filter = $filter }
  if ($s) { $a.CimSession = $s }
  Get-CimInstance @a
}
$os = Q 'Win32_OperatingSystem'
$cs = Q 'Win32_ComputerSystem'
$bios = Q 'Win32_BIOS'
$cpu = @(Q 'Win32_Processor')[0]
$disks = @(Q 'Win32_LogicalDisk' 'DriveType=3' | ForEach-Object {
  [pscustomobject]@{ id = $_.DeviceID; size = [int64]$_.Size; free = [int64]$_.FreeSpace } })
$display = $null
try {
  $m = @{ ClassName = 'StdRegProv'; Namespace = 'root/default'; MethodName = 'GetStringValue';
          Arguments = @{ hDefKey = [uint32]2147483650; sSubKeyName = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'; sValueName = 'DisplayVersion' } }
  if ($s) { $m.CimSession = $s }
  $display = (Invoke-CimMethod @m).sValue
} catch {}
[pscustomobject]@{
  hostname = $cs.Name; domain = $cs.Domain; user = $cs.UserName
  manufacturer = $cs.Manufacturer; model = $cs.Model; serial = $bios.SerialNumber
  os = $os.Caption; version = $os.Version; build = $os.BuildNumber; display_version = $display
  last_boot = $os.LastBootUpTime.ToString('o')
  memory_kb = [int64]$os.TotalVisibleMemorySize; free_kb = [int64]$os.FreePhysicalMemory
  cpu = $cpu.Name; cores = $cpu.NumberOfLogicalProcessors; disks = $disks
} | ConvertTo-Json -Compress -Depth 4
"#;

/// PowerShell `-EncodedCommand` form: base64 of the UTF-16LE script. (A script piped to
/// `-Command -` is run line by line, which breaks multi-line blocks.)
pub fn encode_powershell(script: &str) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes: Vec<u8> = script
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let mut out = String::with_capacity(bytes.len() * 4 / 3 + 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// The useful part of a PowerShell error message.
pub fn powershell_error(stderr: &str) -> String {
    let lines: Vec<&str> = stderr
        .lines()
        .map(str::trim)
        .filter(|l| {
            !l.is_empty()
                && !l.starts_with("At line")
                && !l.starts_with('+')
                && !l.starts_with("CategoryInfo")
                && !l.starts_with("FullyQualifiedErrorId")
                && !l.starts_with("#< CLIXML")
        })
        .take(2)
        .collect();
    if lines.is_empty() {
        "PowerShell reported an error".into()
    } else {
        lines.join(" ")
    }
}

#[derive(Deserialize)]
struct WmiDisk {
    id: Option<String>,
    size: Option<i64>,
    free: Option<i64>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

#[derive(Deserialize)]
struct WmiJson {
    hostname: Option<String>,
    domain: Option<String>,
    user: Option<String>,
    manufacturer: Option<String>,
    model: Option<String>,
    serial: Option<String>,
    os: Option<String>,
    version: Option<String>,
    build: Option<String>,
    display_version: Option<String>,
    last_boot: Option<String>,
    memory_kb: Option<i64>,
    free_kb: Option<i64>,
    cpu: Option<String>,
    cores: Option<u32>,
    disks: Option<OneOrMany<WmiDisk>>,
}

pub fn parse_wmi_json(text: &str) -> Result<RemoteInfo> {
    let j: WmiJson = serde_json::from_str(text.trim()).context("unexpected PowerShell output")?;
    let uptime = j
        .last_boot
        .as_deref()
        .and_then(|b| chrono::DateTime::parse_from_rfc3339(b).ok())
        .map(|boot| {
            let secs = (chrono::Utc::now() - boot.with_timezone(&chrono::Utc))
                .num_seconds()
                .max(0) as u64;
            crate::snmp::format_uptime(secs)
        });
    let disks = match j.disks {
        Some(OneOrMany::One(d)) => vec![d],
        Some(OneOrMany::Many(v)) => v,
        None => vec![],
    };
    let host = match (&j.hostname, &j.domain) {
        (Some(h), Some(d)) if !d.eq_ignore_ascii_case("WORKGROUP") => Some(format!("{h}.{d}")),
        (h, _) => h.clone(),
    };
    Ok(RemoteInfo {
        method: "WMI".into(),
        hostname: host,
        os: j.os.map(|o| match &j.display_version {
            Some(v) => format!("{} {v}", o.trim()),
            None => o.trim().to_string(),
        }),
        kernel: match (j.version, j.build) {
            (Some(v), Some(b)) if !v.ends_with(&b) => Some(format!("{v} (build {b})")),
            (v, _) => v,
        },
        uptime,
        cpu: j
            .cpu
            .map(|c| c.split_whitespace().collect::<Vec<_>>().join(" ")),
        cores: j.cores,
        memory: j.memory_kb.map(|kb| {
            let total = gib(kb as f64 * 1024.0);
            match j.free_kb {
                Some(f) => format!("{total} ({} free)", gib(f as f64 * 1024.0)),
                None => total,
            }
        }),
        model: match (j.manufacturer, j.model) {
            (Some(m), Some(md)) => Some(format!("{} {}", m.trim(), md.trim())),
            (m, md) => m.or(md),
        },
        serial: j.serial.filter(|s| !s.trim().is_empty()),
        users: j.user.into_iter().collect(),
        disks: disks
            .into_iter()
            .map(|d| {
                format!(
                    "{} {} total, {} free",
                    d.id.unwrap_or_default(),
                    gib(d.size.unwrap_or(0) as f64),
                    gib(d.free.unwrap_or(0) as f64)
                )
            })
            .collect(),
    })
}

/// Query a Windows computer over WMI/CIM. With `cred` = None the current Windows user's
/// own credentials are used (domain environments).
pub async fn wmi_info(ip: IpAddr, cred: Option<(&Profile, &Secrets)>) -> Result<RemoteInfo> {
    #[cfg(windows)]
    {
        let mut cmd = tokio::process::Command::new("powershell.exe");
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-OutputFormat",
            "Text",
            "-EncodedCommand",
            &encode_powershell(WMI_SCRIPT),
        ])
        .env("LANSCOPE_TARGET", ip.to_string())
        .env_remove("LANSCOPE_USER")
        .env_remove("LANSCOPE_PASS")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .creation_flags(0x0800_0000)
        .kill_on_drop(true);
        if let Some((p, s)) = cred {
            if p.kind != Kind::Windows {
                bail!("'{}' is not a Windows credential", p.name);
            }
            cmd.env("LANSCOPE_USER", &p.username)
                .env("LANSCOPE_PASS", s.password.clone().unwrap_or_default());
        }
        let child = cmd.spawn().context("starting PowerShell")?;
        let out = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output())
            .await
            .map_err(|_| anyhow!("WMI query timed out"))??;
        let stdout = String::from_utf8_lossy(&out.stdout);
        if !out.status.success() || stdout.trim().is_empty() {
            bail!(
                "WMI query failed: {}",
                powershell_error(&String::from_utf8_lossy(&out.stderr))
            );
        }
        let json = stdout
            .lines()
            .rev()
            .find(|l| l.trim_start().starts_with('{'))
            .unwrap_or(&stdout);
        parse_wmi_json(json)
    }
    #[cfg(not(windows))]
    {
        let _ = (ip, cred);
        bail!("WMI queries run from Windows; use SSH for Linux and macOS machines")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ssh_output() {
        let out = "@@hostname\nnas01\n@@os\nDebian GNU/Linux 12 (bookworm)\n@@kernel\nLinux 6.1.0-18-amd64 x86_64\n\
@@uptime\n 10:22:01 up 12 days,  3:04,  2 users,  load average: 0.10, 0.05, 0.01\n\
@@cpu\n Intel(R) Celeron(R) J4125 CPU @ 2.00GHz\n@@cores\n4\n@@memory\n8233451520\n\
@@model\nQNAP TS-453D \n@@disks\n/ 30G total, 12G free (58% used)\n/share 7.2T total, 3.1T free (57% used)\n\
@@users\nadmin\nroot\n";
        let i = parse_ssh_info(out);
        assert_eq!(i.hostname.as_deref(), Some("nas01"));
        assert_eq!(i.os.as_deref(), Some("Debian GNU/Linux 12 (bookworm)"));
        assert_eq!(i.uptime.as_deref(), Some("12 days, 3:04"));
        assert_eq!(i.cores, Some(4));
        assert_eq!(i.memory.as_deref(), Some("7.7 GiB"));
        assert_eq!(i.disks.len(), 2);
        assert_eq!(i.users, vec!["admin", "root"]);
        assert!(i.rows().iter().any(|(k, _)| *k == "Model"));
    }

    #[test]
    fn parses_wmi_json() {
        let j = r#"{"hostname":"DESKTOP-7Q2","domain":"WORKGROUP","user":"DESKTOP-7Q2\\alice","manufacturer":"Dell Inc.","model":"OptiPlex 7090","serial":"ABC1234","os":"Microsoft Windows 11 Pro","version":"10.0.22631","build":"22631","display_version":"23H2","last_boot":"2026-12-01T08:00:00.0000000+00:00","memory_kb":16651256,"free_kb":8234567,"cpu":"11th Gen Intel(R) Core(TM) i7-11700 @ 2.50GHz","cores":16,"disks":{"id":"C:","size":511101108224,"free":200000000000}}"#;
        let i = parse_wmi_json(j).unwrap();
        assert_eq!(i.hostname.as_deref(), Some("DESKTOP-7Q2"));
        assert_eq!(i.os.as_deref(), Some("Microsoft Windows 11 Pro 23H2"));
        assert_eq!(i.kernel.as_deref(), Some("10.0.22631"));
        assert_eq!(i.model.as_deref(), Some("Dell Inc. OptiPlex 7090"));
        assert_eq!(i.disks.len(), 1);
        assert!(i.memory.unwrap().starts_with("15.9 GiB"));
        assert!(i.uptime.is_some());
        assert!(parse_wmi_json("garbage").is_err());
    }

    #[test]
    fn powershell_encoding() {
        // Known value: "dir" → UTF-16LE 64 00 69 00 72 00
        assert_eq!(encode_powershell("dir"), "ZABpAHIA");
        assert_eq!(encode_powershell("ab"), "YQBiAA==");
        assert_eq!(
            powershell_error("Get-CimInstance : Access is denied.\nAt line:1 char:1\n+ Get-Cim\n    + CategoryInfo : x"),
            "Get-CimInstance : Access is denied."
        );
    }

    /// On Windows CI this runs the real PowerShell script against the local machine.
    #[cfg(windows)]
    #[tokio::test]
    async fn wmi_local_machine() {
        let i = match wmi_info("127.0.0.1".parse().unwrap(), None).await {
            Ok(i) => i,
            Err(e) => panic!("{e:#}"),
        };
        assert!(i.os.unwrap().contains("Windows"));
        assert!(i.cores.unwrap_or(0) > 0);
    }
}
