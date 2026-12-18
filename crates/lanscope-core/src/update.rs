//! Update checks and self-update from GitHub releases.
//!
//! Nothing here runs unless the user asks for it: launch-time checks are **opt-in**
//! ([`Settings::check_on_launch`], off by default). A check is a single anonymous `GET` of
//! `https://api.github.com/repos/<owner>/<repo>/releases/latest`.
//!
//! The updater is written for the update source going away:
//! * GitHub unreachable, slow or failing (DNS, TLS, timeouts, 5xx, a captive portal returning
//!   HTML) → [`CheckError::Unreachable`]; launch checks back off (1 h, 2 h, 4 h … up to 7 days).
//! * Rate limited → [`CheckError::RateLimited`], treated like unreachable.
//! * Repository deleted, renamed away or made private (404/410/451) → [`CheckError::SourceGone`].
//!   After [`GONE_LIMIT`] such answers in a row, launch checks stop and the user is told once;
//!   they can point LanScope at a new source (`owner/repo`) or keep using it as it is.
//! * A renamed repository that GitHub redirects is followed automatically.
//!
//! Installing verifies the archive against the release's `SHA256SUMS.txt` and refuses releases
//! without one; binaries are swapped in place (on Windows the running `.exe` is renamed to
//! `.old` first and removed on the next start, see [`cleanup_old_binaries`]).

use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Where official releases are published.
pub const DEFAULT_REPO: &str = "Fantastic-Dave/lanscope";
/// The version of this build.
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Consecutive "repository not found" answers before launch checks stop.
pub const GONE_LIMIT: u32 = 3;
/// Launch checks after a successful one are skipped for this long.
pub const MIN_INTERVAL_HOURS: i64 = 1;
const CHECKSUMS: &str = "SHA256SUMS.txt";
const MAX_DOWNLOAD: u64 = 200 * 1024 * 1024;

// ── Settings ────────────────────────────────────────────────────────────────

/// Update preferences and check history, shared by the GUI and the CLI (`update.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Settings {
    /// Check for a new version when LanScope starts. Off until the user turns it on.
    pub check_on_launch: bool,
    /// The user has answered the "check for updates?" question (GUI asks once).
    pub asked: bool,
    /// Another `owner/repo` to take releases from (a fork, or the project's new home).
    pub repo: Option<String>,
    /// A version the user chose to skip; launch checks don't announce it.
    pub skip_version: Option<String>,
    pub last_success: Option<DateTime<Utc>>,
    pub last_failure: Option<DateTime<Utc>>,
    /// Consecutive failed checks (any reason), for back-off.
    pub failures: u32,
    /// Consecutive "repository not found" answers.
    pub gone_count: u32,
    /// The newest version seen by the last successful check.
    pub latest_seen: Option<String>,
}

fn data_dir() -> Option<PathBuf> {
    std::env::var_os("LANSCOPE_DATA_DIR")
        .map(PathBuf::from)
        .or_else(|| dirs::data_dir().map(|d| d.join("LanScope")))
}

impl Settings {
    pub fn path() -> Option<PathBuf> {
        data_dir().map(|d| d.join("update.json"))
    }

    /// Missing or unreadable settings mean the defaults (no launch checks).
    pub fn load() -> Self {
        Self::path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> Result<()> {
        let path = Self::path().ok_or_else(|| anyhow!("no data folder for settings"))?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// The source in use: `LANSCOPE_UPDATE_REPO`, then the saved one, then the official repo.
    pub fn repo(&self) -> String {
        std::env::var("LANSCOPE_UPDATE_REPO")
            .ok()
            .filter(|r| valid_repo(r))
            .or_else(|| self.repo.clone().filter(|r| valid_repo(r)))
            .unwrap_or_else(|| DEFAULT_REPO.to_string())
    }

    /// Launch checks have stopped because the source kept answering "not found".
    pub fn source_gone(&self) -> bool {
        self.gone_count >= GONE_LIMIT
    }

    /// Whether a launch-time check should run now.
    pub fn launch_check_due(&self, now: DateTime<Utc>) -> bool {
        if !self.check_on_launch || self.source_gone() {
            return false;
        }
        if self.failures > 0 {
            if let Some(t) = self.last_failure {
                return now - t >= backoff(self.failures);
            }
        }
        match self.last_success {
            Some(t) => now - t >= ChronoDuration::hours(MIN_INTERVAL_HOURS),
            None => true,
        }
    }

    /// Records a check's result. Returns `true` when this result has just stopped launch checks
    /// (the source has gone), so the caller can tell the user once.
    pub fn record(&mut self, result: &Result<Check, CheckError>, now: DateTime<Utc>) -> bool {
        match result {
            Ok(check) => {
                self.last_success = Some(now);
                self.failures = 0;
                self.gone_count = 0;
                self.latest_seen = Some(check.latest().to_string());
                false
            }
            Err(e) => {
                self.last_failure = Some(now);
                self.failures = self.failures.saturating_add(1);
                if matches!(e, CheckError::SourceGone { .. }) {
                    let was = self.source_gone();
                    self.gone_count = self.gone_count.saturating_add(1);
                    !was && self.source_gone()
                } else {
                    false
                }
            }
        }
    }

    /// Sets a new source (`None` = the official one) and clears the history of the old one.
    pub fn set_repo(&mut self, repo: Option<String>) -> Result<()> {
        if let Some(r) = &repo {
            if !valid_repo(r) {
                bail!("'{r}' is not a GitHub repository; use the form owner/name");
            }
        }
        self.repo = repo.filter(|r| r != DEFAULT_REPO);
        self.gone_count = 0;
        self.failures = 0;
        self.last_failure = None;
        self.last_success = None;
        Ok(())
    }
}

/// 1 h after the first failure, doubling up to 7 days.
pub fn backoff(failures: u32) -> ChronoDuration {
    let hours = 1i64 << failures.saturating_sub(1).min(8);
    ChronoDuration::hours(hours.min(24 * 7))
}

pub fn valid_repo(r: &str) -> bool {
    let mut parts = r.split('/');
    let ok = |s: Option<&str>| {
        s.is_some_and(|s| {
            !s.is_empty()
                && s.len() <= 100
                && s != "."
                && s != ".."
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
        })
    };
    ok(parts.next()) && ok(parts.next()) && parts.next().is_none()
}

// ── Versions ────────────────────────────────────────────────────────────────

/// A `major.minor.patch[-pre]` version, as in release tags (`v0.4.0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<String>,
}

impl Version {
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim().trim_start_matches(['v', 'V']);
        let (core, pre) = match s.split_once('-') {
            Some((c, p)) => (c, Some(p.to_string())),
            None => (s.split('+').next().unwrap_or(s), None),
        };
        let mut n = core.split('.').map(|p| p.parse::<u64>().ok());
        let major = n.next()??;
        let minor = n.next().unwrap_or(Some(0))?;
        let patch = n.next().unwrap_or(Some(0))?;
        if n.next().is_some() {
            return None;
        }
        Some(Version {
            major,
            minor,
            patch,
            pre,
        })
    }

    pub fn current() -> Self {
        Self::parse(CURRENT_VERSION).expect("crate version is valid")
    }
}

impl Ord for Version {
    fn cmp(&self, o: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(o.major, o.minor, o.patch))
            .then_with(|| match (&self.pre, &o.pre) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater, // 1.0.0 > 1.0.0-rc1
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if let Some(p) = &self.pre {
            write!(f, "-{p}")?;
        }
        Ok(())
    }
}

// ── Checking ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct Asset {
    pub name: String,
    pub url: String,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct Release {
    pub version: Version,
    pub tag: String,
    pub name: String,
    pub notes: String,
    pub page: String,
    pub published: Option<DateTime<Utc>>,
    /// The archive for this platform, if the release has one.
    pub asset: Option<Asset>,
    pub checksums: Option<Asset>,
}

impl Release {
    /// Why this release can't be installed automatically, if it can't.
    pub fn install_blocker(&self) -> Option<String> {
        if self.asset.is_none() {
            return Some(match platform_target() {
                Some(t) => format!("this release has no download for your system ({t})"),
                None => "there are no ready-made downloads for your system".into(),
            });
        }
        if self.checksums.is_none() {
            return Some(format!(
                "this release has no {CHECKSUMS}, so the download can't be verified"
            ));
        }
        None
    }
}

#[derive(Debug, Clone)]
pub enum Check {
    UpToDate { latest: Version },
    Available(Box<Release>),
}

impl Check {
    pub fn latest(&self) -> &Version {
        match self {
            Check::UpToDate { latest } => latest,
            Check::Available(r) => &r.version,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum CheckError {
    /// GitHub couldn't be reached or answered with an error page.
    Unreachable(String),
    /// GitHub's anonymous API limit; `retry_after` when it says.
    RateLimited { retry_after: Option<DateTime<Utc>> },
    /// The repository no longer exists (or is private, or blocked).
    SourceGone { repo: String },
    /// The repository exists but has no published release.
    NoReleases { repo: String },
}

impl fmt::Display for CheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CheckError::Unreachable(why) => write!(
                f,
                "couldn't reach GitHub to check for updates ({why}). LanScope keeps working; try again later"
            ),
            CheckError::RateLimited { retry_after } => {
                write!(f, "GitHub is limiting update checks from your network")?;
                if let Some(t) = retry_after {
                    write!(f, " until {}", t.with_timezone(&chrono::Local).format("%H:%M"))?;
                }
                write!(f, "; try again later")
            }
            CheckError::SourceGone { repo } => write!(
                f,
                "the update source github.com/{repo} no longer exists (it may have moved, been made private or been deleted). \
                 LanScope keeps working; to get updates, point it at the project's new home"
            ),
            CheckError::NoReleases { repo } => {
                write!(f, "github.com/{repo} has no published releases yet")
            }
        }
    }
}

impl std::error::Error for CheckError {}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    published_at: Option<DateTime<Utc>>,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

/// The release target this binary was built for, as used in archive names.
pub fn platform_target() -> Option<&'static str> {
    if cfg!(all(windows, target_arch = "x86_64")) {
        Some("x86_64-pc-windows-msvc")
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Some("aarch64-apple-darwin")
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        Some("x86_64-apple-darwin")
    } else if cfg!(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu"
    )) {
        Some("x86_64-unknown-linux-gnu")
    } else {
        None
    }
}

fn archive_name(tag: &str, target: &str) -> String {
    let ext = if target.contains("windows") {
        "zip"
    } else {
        "tar.gz"
    };
    format!("lanscope-{tag}-{target}.{ext}")
}

fn api_base() -> String {
    // Lets tests point at a local server; not shown anywhere in the UI.
    std::env::var("LANSCOPE_UPDATE_API")
        .ok()
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "https://api.github.com".into())
        .trim_end_matches('/')
        .to_string()
}

/// Certificates are checked against the operating system's trust store first, so networks
/// whose proxy re-signs HTTPS with a company certificate work; the built-in Mozilla roots are
/// the fallback when the system store can't be used.
fn agent(total: Option<Duration>) -> ureq::Agent {
    agent_with(total, ureq::tls::RootCerts::PlatformVerifier)
}

fn agent_with(total: Option<Duration>, roots: ureq::tls::RootCerts) -> ureq::Agent {
    #[allow(deprecated)] // the ring provider avoids a C toolchain on Windows
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(roots)
        .unversioned_rustls_crypto_provider(provider)
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        .http_status_as_error(false)
        .user_agent(format!(
            "LanScope/{CURRENT_VERSION} (+https://github.com/{DEFAULT_REPO})"
        ))
        .max_redirects(5)
        .timeout_global(total)
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_per_read(Some(Duration::from_secs(30)))
        .build()
        .into()
}

fn is_tls_error(e: &ureq::Error) -> bool {
    matches!(e, ureq::Error::Tls(_) | ureq::Error::Rustls(_))
        || e.to_string().to_ascii_lowercase().contains("certificate")
}

/// Sends a GET, retrying once with the built-in roots if the system's trust store failed.
fn call(
    agent: &ureq::Agent,
    total: Option<Duration>,
    req: impl Fn(&ureq::Agent) -> Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<ureq::http::Response<ureq::Body>, ureq::Error> {
    match req(agent) {
        Err(e) if is_tls_error(&e) => {
            req(&agent_with(total, ureq::tls::RootCerts::WebPki)).map_err(|_| e)
        }
        r => r,
    }
}

fn transport_reason(e: &ureq::Error) -> String {
    if is_tls_error(e) {
        return format!(
            "secure connection failed — a proxy or firewall may be intercepting it: {e}"
        );
    }
    match e {
        ureq::Error::HostNotFound => "no internet connection or DNS failure".into(),
        ureq::Error::Timeout(_) => "timed out".into(),
        ureq::Error::Io(io) => match io.kind() {
            std::io::ErrorKind::ConnectionRefused => "connection refused".into(),
            std::io::ErrorKind::ConnectionReset => "connection reset".into(),
            _ => io.to_string(),
        },
        ureq::Error::RedirectFailed | ureq::Error::TooManyRedirects => "too many redirects".into(),
        other => other.to_string(),
    }
}

fn get(
    agent: &ureq::Agent,
    total: Option<Duration>,
    url: &str,
) -> Result<(u16, String, ureq::http::HeaderMap), CheckError> {
    let mut resp = call(agent, total, |a| {
        a.get(url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .call()
    })
    .map_err(|e| CheckError::Unreachable(transport_reason(&e)))?;
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = resp
        .body_mut()
        .with_config()
        .limit(4 * 1024 * 1024)
        .read_to_string()
        .map_err(|e| CheckError::Unreachable(transport_reason(&e)))?;
    Ok((status, body, headers))
}

fn rate_limited(status: u16, headers: &ureq::http::HeaderMap) -> Option<CheckError> {
    let h = |n: &str| headers.get(n).and_then(|v| v.to_str().ok());
    let exhausted = h("x-ratelimit-remaining") == Some("0");
    if status == 429 || (status == 403 && (exhausted || h("retry-after").is_some())) {
        let retry_after = h("x-ratelimit-reset")
            .and_then(|s| s.parse::<i64>().ok())
            .and_then(|t| DateTime::from_timestamp(t, 0))
            .or_else(|| {
                h("retry-after")
                    .and_then(|s| s.parse::<i64>().ok())
                    .map(|s| Utc::now() + ChronoDuration::seconds(s))
            });
        return Some(CheckError::RateLimited { retry_after });
    }
    None
}

/// Asks GitHub for the latest release of `repo`. `timeout` bounds the whole check.
pub fn check(repo: &str, timeout: Duration) -> Result<Check, CheckError> {
    if !valid_repo(repo) {
        return Err(CheckError::SourceGone { repo: repo.into() });
    }
    let total = Some(timeout);
    let agent = agent(total);
    let base = api_base();
    let (status, body, headers) = get(
        &agent,
        total,
        &format!("{base}/repos/{repo}/releases/latest"),
    )?;
    if let Some(e) = rate_limited(status, &headers) {
        return Err(e);
    }
    match status {
        200 => {}
        404 => {
            // Either the repository is gone, or it simply has no releases.
            let (s, _, h) = get(&agent, total, &format!("{base}/repos/{repo}"))?;
            if let Some(e) = rate_limited(s, &h) {
                return Err(e);
            }
            return Err(match s {
                200 => CheckError::NoReleases { repo: repo.into() },
                404 | 410 | 451 => CheckError::SourceGone { repo: repo.into() },
                s => CheckError::Unreachable(format!("GitHub answered {s}")),
            });
        }
        410 | 451 => return Err(CheckError::SourceGone { repo: repo.into() }),
        s => return Err(CheckError::Unreachable(format!("GitHub answered {s}"))),
    }
    let rel: GhRelease = serde_json::from_str(&body).map_err(|_| {
        CheckError::Unreachable(
            "the answer wasn't from GitHub's API — a captive portal or proxy may be in the way"
                .into(),
        )
    })?;
    interpret(rel, &Version::current(), platform_target())
}

fn interpret(rel: GhRelease, current: &Version, target: Option<&str>) -> Result<Check, CheckError> {
    let version = Version::parse(&rel.tag_name).ok_or_else(|| {
        CheckError::Unreachable(format!(
            "the latest release tag '{}' isn't a version",
            rel.tag_name
        ))
    })?;
    if rel.draft || rel.prerelease || version <= *current {
        return Ok(Check::UpToDate { latest: version });
    }
    let find = |name: &str| {
        rel.assets.iter().find(|a| a.name == name).map(|a| Asset {
            name: a.name.clone(),
            url: a.browser_download_url.clone(),
            size: a.size,
        })
    };
    let asset = target.and_then(|t| find(&archive_name(&rel.tag_name, t)));
    let checksums = find(CHECKSUMS);
    Ok(Check::Available(Box::new(Release {
        name: rel
            .name
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| format!("LanScope {}", rel.tag_name)),
        tag: rel.tag_name,
        version,
        notes: rel.body.unwrap_or_default(),
        page: rel.html_url,
        published: rel.published_at,
        asset,
        checksums,
    })))
}

/// Runs a launch-time check if one is due, recording the result in the settings file.
/// `None` when no check was due (or launch checks are off).
pub fn launch_check(timeout: Duration) -> Option<LaunchResult> {
    let mut s = Settings::load();
    let now = Utc::now();
    if !s.launch_check_due(now) {
        return None;
    }
    let result = check(&s.repo(), timeout);
    let gone_now = s.record(&result, now);
    let _ = s.save();
    Some(LaunchResult {
        announce: match &result {
            Ok(Check::Available(r)) => s.skip_version.as_deref() != Some(&r.version.to_string()),
            _ => false,
        },
        result,
        source_stopped: gone_now,
    })
}

pub struct LaunchResult {
    pub result: Result<Check, CheckError>,
    /// A new version the user hasn't chosen to skip.
    pub announce: bool,
    /// Launch checks have just been switched off because the source is gone; tell the user.
    pub source_stopped: bool,
}

/// Runs a check the user asked for, recording it like a launch check.
pub fn manual_check(timeout: Duration) -> Result<Check, CheckError> {
    let mut s = Settings::load();
    let result = check(&s.repo(), timeout);
    s.record(&result, Utc::now());
    let _ = s.save();
    result
}

// ── Installing ──────────────────────────────────────────────────────────────

/// The binaries a release contains, as installed next to each other.
fn binary_names() -> [String; 2] {
    let ext = std::env::consts::EXE_SUFFIX;
    [format!("lanscope{ext}"), format!("lanscope-gui{ext}")]
}

static RUNNING_EXE: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();

/// The running program's path, as it was at startup. (After an update has replaced it, Linux
/// reports the old, deleted file instead.) [`cleanup_old_binaries`] records it at startup.
fn running_exe() -> Result<PathBuf> {
    RUNNING_EXE
        .get_or_init(|| {
            let exe = std::env::current_exe().ok()?;
            Some(exe.canonicalize().unwrap_or(exe))
        })
        .clone()
        .ok_or_else(|| anyhow!("couldn't find the running program"))
}

/// The folder LanScope's binaries live in.
pub fn install_dir() -> Result<PathBuf> {
    let exe = running_exe()?;
    exe.parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| anyhow!("the program has no folder"))
}

/// Why self-update isn't offered for this installation, if it isn't.
pub fn self_update_blocker() -> Option<String> {
    let dir = match install_dir() {
        Ok(d) => d,
        Err(e) => return Some(e.to_string()),
    };
    // Package managers own these; let them do the updating.
    let managed = [
        "/usr/bin",
        "/usr/sbin",
        "/bin",
        "/nix/store",
        "/snap/",
        "/opt/homebrew/Cellar",
        "/usr/local/Cellar",
    ];
    let d = dir.to_string_lossy();
    if managed.iter().any(|m| d.starts_with(m)) {
        return Some(format!(
            "LanScope in {d} was installed by a package manager; update it there"
        ));
    }
    if dir.join("Cargo.toml").exists()
        || d.contains("/target/debug")
        || d.contains("\\target\\debug")
    {
        return Some("this is a development build".into());
    }
    let probe = dir.join(format!(".lanscope-write-test-{}", std::process::id()));
    match std::fs::File::create(&probe) {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            None
        }
        Err(_) => Some(format!(
            "LanScope's folder ({d}) can't be written to — run LanScope as an administrator to update, or download the new version yourself"
        )),
    }
}

/// Call at startup: notes where the program lives and removes binaries left over from a
/// previous update (Windows renames the running one rather than deleting it).
pub fn cleanup_old_binaries() {
    if let Ok(dir) = install_dir() {
        for name in binary_names() {
            let _ = std::fs::remove_file(dir.join(format!("{name}.old")));
        }
    }
}

#[derive(Debug, Clone)]
pub struct Installed {
    pub version: Version,
    pub replaced: Vec<PathBuf>,
}

/// Downloads, verifies and installs `release`. `progress(done, total)` is called as it downloads.
pub fn install(release: &Release, mut progress: impl FnMut(u64, u64)) -> Result<Installed> {
    if let Some(why) = release.install_blocker() {
        bail!("can't update automatically: {why}");
    }
    if let Some(why) = self_update_blocker() {
        bail!("can't update automatically: {why}");
    }
    let asset = release.asset.as_ref().expect("checked above");
    let sums = release.checksums.as_ref().expect("checked above");
    let agent = agent(None);

    let expected = {
        let text = download_to_vec(&agent, &sums.url, 1024 * 1024)?;
        let text = String::from_utf8_lossy(&text);
        checksum_for(&text, &asset.name).ok_or_else(|| {
            anyhow!(
                "{CHECKSUMS} has no entry for {}; not installing",
                asset.name
            )
        })?
    };

    let dir = install_dir()?;
    let work = dir.join(format!(".lanscope-update-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).context("creating a temporary folder for the update")?;
    let result = (|| {
        let archive = work.join(&asset.name);
        let actual = download_to_file(&agent, &asset.url, &archive, asset.size, &mut progress)?;
        if !actual.eq_ignore_ascii_case(&expected) {
            bail!(
                "the download doesn't match the release's checksum (expected {expected}, got {actual}); nothing was changed"
            );
        }
        let extracted = extract_binaries(&archive, &work)?;
        replace_binaries(&dir, &extracted)
    })();
    let _ = std::fs::remove_dir_all(&work);
    Ok(Installed {
        version: release.version.clone(),
        replaced: result?,
    })
}

fn download_to_vec(agent: &ureq::Agent, url: &str, limit: u64) -> Result<Vec<u8>> {
    let mut resp = call(agent, None, |a| a.get(url).call())
        .map_err(|e| anyhow!("download failed: {}", transport_reason(&e)))?;
    let status = resp.status().as_u16();
    if status != 200 {
        bail!("download failed: the server answered {status}");
    }
    let mut out = Vec::new();
    resp.body_mut()
        .with_config()
        .limit(limit)
        .reader()
        .read_to_end(&mut out)
        .context("download interrupted")?;
    Ok(out)
}

/// Streams `url` to `path`, returning the file's SHA-256 (hex).
fn download_to_file(
    agent: &ureq::Agent,
    url: &str,
    path: &Path,
    expected_size: u64,
    progress: &mut impl FnMut(u64, u64),
) -> Result<String> {
    let resp = call(agent, None, |a| a.get(url).call())
        .map_err(|e| anyhow!("download failed: {}", transport_reason(&e)))?;
    let status = resp.status().as_u16();
    if status != 200 {
        bail!("download failed: the server answered {status}");
    }
    let total = resp
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok()?.parse().ok())
        .unwrap_or(expected_size);
    let mut reader = resp
        .into_body()
        .into_with_config()
        .limit(MAX_DOWNLOAD)
        .reader();
    let mut file = std::fs::File::create(path).context("saving the download")?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut done = 0u64;
    loop {
        let n = reader.read(&mut buf).context("download interrupted")?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        file.write_all(&buf[..n]).context("saving the download")?;
        done += n as u64;
        progress(done, total);
    }
    file.sync_all()?;
    if expected_size > 0 && done != expected_size {
        bail!("the download was incomplete ({done} of {expected_size} bytes)");
    }
    Ok(hex(&hasher.finalize()))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Finds `name`'s hash in `sha256sum` output (`<hex>  <name>` or `<hex> *<name>`).
pub fn checksum_for(sums: &str, name: &str) -> Option<String> {
    sums.lines().find_map(|l| {
        let (hash, file) = l.trim().split_once(char::is_whitespace)?;
        let file = file.trim_start().trim_start_matches('*');
        let file = file.rsplit('/').next().unwrap_or(file);
        (file == name && hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()))
            .then(|| hash.to_ascii_lowercase())
    })
}

/// Pulls just the LanScope binaries out of a release archive into `out`. Entries are matched
/// by file name only, so nothing in the archive can write outside `out`.
fn extract_binaries(archive: &Path, out: &Path) -> Result<Vec<(String, PathBuf)>> {
    let wanted = binary_names();
    let mut found: Vec<(String, PathBuf)> = Vec::new();
    let mut take = |name: &str, reader: &mut dyn Read| -> Result<()> {
        if let Some(w) = wanted.iter().find(|w| w.as_str() == name) {
            if found.iter().any(|(n, _)| n == w) {
                return Ok(());
            }
            let dest = out.join(format!("{w}.new"));
            let mut f = std::fs::File::create(&dest)?;
            std::io::copy(&mut reader.take(MAX_DOWNLOAD), &mut f)?;
            f.sync_all()?;
            found.push((w.clone(), dest));
        }
        Ok(())
    };
    let file = std::fs::File::open(archive)?;
    let is_zip = archive.extension().is_some_and(|e| e == "zip");
    if is_zip {
        let mut zip = zip::ZipArchive::new(file).context("the download isn't a valid zip file")?;
        for i in 0..zip.len() {
            let mut entry = zip.by_index(i)?;
            if !entry.is_file() {
                continue;
            }
            let name = entry
                .name()?
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or_default()
                .to_string();
            take(&name, &mut entry)?;
        }
    } else {
        let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(file));
        for entry in tar
            .entries()
            .context("the download isn't a valid archive")?
        {
            let mut entry = entry?;
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let name = entry
                .path()?
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            take(&name, &mut entry)?;
        }
    }
    if found.is_empty() {
        bail!("the download doesn't contain LanScope's programs");
    }
    Ok(found)
}

/// Swaps the new binaries in. Only binaries already installed in `dir` are replaced (plus the
/// running one). If anything fails, everything already swapped is put back.
fn replace_binaries(dir: &Path, new: &[(String, PathBuf)]) -> Result<Vec<PathBuf>> {
    let running = running_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
    let mut done: Vec<(PathBuf, PathBuf)> = Vec::new(); // (target, backup)
    let restore = |done: &[(PathBuf, PathBuf)]| {
        for (target, backup) in done.iter().rev() {
            let _ = std::fs::remove_file(target);
            let _ = std::fs::rename(backup, target);
        }
    };
    for (name, file) in new {
        let target = dir.join(name);
        if !target.exists() && running.as_deref() != Some(name.as_str()) {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o755))?;
        }
        let backup = dir.join(format!("{name}.old"));
        let _ = std::fs::remove_file(&backup);
        let step = (|| -> Result<()> {
            if target.exists() {
                std::fs::rename(&target, &backup)
                    .with_context(|| format!("moving the old {name} aside"))?;
            }
            std::fs::rename(file, &target).with_context(|| format!("installing the new {name}"))
        })();
        if let Err(e) = step {
            if backup.exists() && !target.exists() {
                let _ = std::fs::rename(&backup, &target);
            }
            restore(&done);
            return Err(e);
        }
        done.push((target, backup));
    }
    let replaced = done.iter().map(|(t, _)| t.clone()).collect();
    // Unix can delete the old files now; Windows can't delete a running .exe, so those wait for
    // cleanup_old_binaries on the next start.
    for (_, backup) in &done {
        let _ = std::fs::remove_file(backup);
    }
    Ok(replaced)
}

/// Starts the freshly installed copy of the running program.
pub fn relaunch() -> Result<()> {
    std::process::Command::new(running_exe()?)
        .spawn()
        .context("starting the new version")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rel(tag: &str, assets: &[&str]) -> GhRelease {
        GhRelease {
            tag_name: tag.into(),
            name: None,
            body: Some("notes".into()),
            html_url: "https://example/rel".into(),
            draft: false,
            prerelease: false,
            published_at: None,
            assets: assets
                .iter()
                .map(|n| GhAsset {
                    name: n.to_string(),
                    browser_download_url: format!("https://dl/{n}"),
                    size: 10,
                })
                .collect(),
        }
    }

    #[test]
    fn versions() {
        let v = |s| Version::parse(s).unwrap();
        assert!(v("v0.10.0") > v("0.9.9"));
        assert!(v("1.0.0") > v("1.0.0-rc.1"));
        assert_eq!(v("v1.2"), v("1.2.0"));
        assert_eq!(v("0.4.0").to_string(), "0.4.0");
        assert!(Version::parse("latest").is_none());
        assert!(Version::parse("1.2.3.4").is_none());
    }

    #[test]
    fn picks_platform_asset() {
        let cur = Version::parse("0.4.0").unwrap();
        let t = "x86_64-unknown-linux-gnu";
        let r = rel(
            "v0.5.0",
            &[
                "lanscope-v0.5.0-x86_64-unknown-linux-gnu.tar.gz",
                "lanscope-v0.5.0-x86_64-pc-windows-msvc.zip",
                "SHA256SUMS.txt",
            ],
        );
        match interpret(r, &cur, Some(t)).unwrap() {
            Check::Available(r) => {
                assert_eq!(
                    r.asset.unwrap().name,
                    "lanscope-v0.5.0-x86_64-unknown-linux-gnu.tar.gz"
                );
                assert!(r.checksums.is_some());
            }
            c => panic!("{c:?}"),
        }
        let w = interpret(
            rel("v0.5.0", &["lanscope-v0.5.0-x86_64-pc-windows-msvc.zip"]),
            &cur,
            Some("x86_64-pc-windows-msvc"),
        )
        .unwrap();
        let Check::Available(w) = w else { panic!() };
        assert!(w.install_blocker().unwrap().contains("SHA256SUMS"));
        // Older, equal, prerelease → up to date.
        assert!(matches!(
            interpret(rel("v0.4.0", &[]), &cur, Some(t)).unwrap(),
            Check::UpToDate { .. }
        ));
        assert!(matches!(
            interpret(rel("v0.3.9", &[]), &cur, Some(t)).unwrap(),
            Check::UpToDate { .. }
        ));
        let mut pre = rel("v0.6.0-beta", &[]);
        pre.prerelease = true;
        assert!(matches!(
            interpret(pre, &cur, Some(t)).unwrap(),
            Check::UpToDate { .. }
        ));
    }

    #[test]
    fn checksums_file() {
        let h = "a".repeat(64);
        let sums = format!(
            "{h}  lanscope-v1-x.tar.gz\n{}  *other.zip\n",
            "B".repeat(64)
        );
        assert_eq!(checksum_for(&sums, "lanscope-v1-x.tar.gz"), Some(h));
        assert_eq!(checksum_for(&sums, "other.zip"), Some("b".repeat(64)));
        assert_eq!(checksum_for(&sums, "missing"), None);
        assert_eq!(checksum_for("xyz  f", "f"), None);
    }

    #[test]
    fn repo_names() {
        assert!(valid_repo("Fantastic-Dave/lanscope"));
        assert!(valid_repo("a.b/c_d"));
        for bad in [
            "",
            "x",
            "a/b/c",
            "../x",
            "a/..",
            "a b/c",
            "https://github.com/a/b",
        ] {
            assert!(!valid_repo(bad), "{bad}");
        }
    }

    #[test]
    fn launch_policy_and_backoff() {
        let now = Utc::now();
        let mut s = Settings::default();
        assert!(!s.launch_check_due(now), "opt-in: off by default");
        s.check_on_launch = true;
        assert!(s.launch_check_due(now));

        // Success → not again within the hour.
        let ok: Result<Check, CheckError> = Ok(Check::UpToDate {
            latest: Version::current(),
        });
        assert!(!s.record(&ok, now));
        assert!(!s.launch_check_due(now + ChronoDuration::minutes(30)));
        assert!(s.launch_check_due(now + ChronoDuration::minutes(61)));

        // GitHub down → back off 1 h, 2 h, 4 h …
        let down = Err(CheckError::Unreachable("timed out".into()));
        s.record(&down, now);
        assert!(!s.launch_check_due(now + ChronoDuration::minutes(59)));
        assert!(s.launch_check_due(now + ChronoDuration::minutes(61)));
        s.record(&down, now);
        assert!(!s.launch_check_due(now + ChronoDuration::minutes(119)));
        assert_eq!(backoff(1), ChronoDuration::hours(1));
        assert_eq!(backoff(4), ChronoDuration::hours(8));
        assert_eq!(backoff(40), ChronoDuration::hours(24 * 7));

        // Repository gone three times running → launch checks stop, reported once.
        let gone = Err(CheckError::SourceGone {
            repo: DEFAULT_REPO.into(),
        });
        assert!(!s.record(&gone, now));
        assert!(!s.record(&gone, now));
        assert!(s.record(&gone, now), "third time stops checks");
        assert!(!s.record(&gone, now), "only reported once");
        assert!(s.source_gone());
        assert!(!s.launch_check_due(now + ChronoDuration::days(30)));

        // A new source starts afresh; a success clears everything.
        s.set_repo(Some("someone/lanscope".into())).unwrap();
        assert!(!s.source_gone());
        assert_eq!(s.repo(), "someone/lanscope");
        assert!(s.set_repo(Some("not a repo".into())).is_err());
        s.set_repo(Some(DEFAULT_REPO.into())).unwrap();
        assert_eq!(s.repo, None);
    }

    #[test]
    fn error_texts_reassure() {
        let gone = CheckError::SourceGone { repo: "a/b".into() }.to_string();
        assert!(gone.contains("github.com/a/b") && gone.contains("keeps working"));
        assert!(CheckError::Unreachable("x".into())
            .to_string()
            .contains("keeps working"));
    }

    /// Builds a fake release archive and checks only the binaries come out.
    #[test]
    fn extracts_only_binaries() {
        let dir = std::env::temp_dir().join(format!("ls-upd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let [cli, gui] = binary_names();
        let archive = dir.join("a.tar.gz");
        {
            let f = std::fs::File::create(&archive).unwrap();
            let mut t = tar::Builder::new(flate2::write::GzEncoder::new(
                f,
                flate2::Compression::fast(),
            ));
            for (path, data) in [
                (format!("lanscope-v9/{cli}"), b"cli".as_slice()),
                (format!("lanscope-v9/{gui}"), b"gui".as_slice()),
                ("lanscope-v9/README.md".into(), b"readme".as_slice()),
            ] {
                let mut h = tar::Header::new_gnu();
                h.set_size(data.len() as u64);
                h.set_mode(0o755);
                h.set_cksum();
                t.append_data(&mut h, path, data).unwrap();
            }
            t.into_inner().unwrap().finish().unwrap();
        }
        let out = dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let got = extract_binaries(&archive, &out).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(std::fs::read(&got[0].1).unwrap(), b"cli");

        // replace_binaries swaps an existing file and leaves no backup behind.
        let inst = dir.join("inst");
        std::fs::create_dir_all(&inst).unwrap();
        std::fs::write(inst.join(&cli), b"old").unwrap();
        let replaced = replace_binaries(&inst, &got).unwrap();
        assert_eq!(
            replaced,
            vec![inst.join(&cli)],
            "gui wasn't installed, so it's not added"
        );
        assert_eq!(std::fs::read(inst.join(&cli)).unwrap(), b"cli");
        assert!(!inst.join(format!("{cli}.old")).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
