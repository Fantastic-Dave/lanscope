//! Saved credentials for SNMPv3, SSH and Windows (WMI/PowerShell) queries.
//!
//! Profiles — name, user name, protocol settings — live in `credentials.json` next to the
//! device list. **Passwords never go in that file**: they are kept in the operating
//! system's credential store (Windows Credential Manager, macOS Keychain, or the Secret
//! Service on Linux desktops).
//!
//! Headless Linux machines (e.g. a server running `lanscope watch`) usually have no Secret
//! Service. There, set `LANSCOPE_SECRETS=file` to keep secrets in `secrets.json` in the
//! same folder, readable only by your user. That file is not encrypted.

use crate::snmp::{AuthProtocol, PrivProtocol};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const SERVICE: &str = "LanScope";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// SNMP version 3 (user-based security).
    Snmpv3,
    /// SSH password or key login.
    Ssh,
    /// Windows account for WMI / PowerShell remoting.
    Windows,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Snmpv3 => "SNMPv3",
            Kind::Ssh => "SSH",
            Kind::Windows => "Windows",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub name: String,
    pub kind: Kind,
    /// User name; for Windows `DOMAIN\user`, `.\user` or `user@domain`.
    pub username: String,
    #[serde(default)]
    pub snmp_auth: AuthProtocol,
    #[serde(default)]
    pub snmp_privacy: PrivProtocol,
    /// SSH port.
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    /// SSH private key file (OpenSSH format). The password then unlocks the key, if set.
    #[serde(default)]
    pub key_file: Option<PathBuf>,
}

fn default_ssh_port() -> u16 {
    22
}

impl Profile {
    pub fn new(name: &str, kind: Kind, username: &str) -> Self {
        Profile {
            name: name.trim().to_string(),
            kind,
            username: username.trim().to_string(),
            snmp_auth: AuthProtocol::Sha1,
            snmp_privacy: PrivProtocol::Aes128,
            port: 22,
            key_file: None,
        }
    }
}

/// The secret parts of a profile.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Secrets {
    /// Login password, SNMPv3 authentication passphrase, or SSH key passphrase.
    pub password: Option<String>,
    /// SNMPv3 privacy (encryption) passphrase.
    pub privacy: Option<String>,
}

#[derive(Debug, Clone)]
enum Backend {
    Keyring,
    File(PathBuf),
}

#[derive(Debug)]
pub struct Store {
    path: Option<PathBuf>,
    profiles: BTreeMap<String, Profile>,
    backend: Backend,
}

#[derive(Serialize, Deserialize)]
struct FileFormat {
    version: u32,
    profiles: Vec<Profile>,
}

fn data_dir() -> Option<PathBuf> {
    std::env::var_os("LANSCOPE_DATA_DIR")
        .map(PathBuf::from)
        .or_else(|| dirs::data_dir().map(|d| d.join("LanScope")))
}

impl Store {
    pub fn default_path() -> Option<PathBuf> {
        data_dir().map(|d| d.join("credentials.json"))
    }

    /// Load profiles from the default location, using the OS credential store for secrets
    /// (or `secrets.json` when `LANSCOPE_SECRETS=file`).
    pub fn load_default() -> Self {
        let path = Self::default_path();
        let backend = match (std::env::var("LANSCOPE_SECRETS").as_deref(), &path) {
            (Ok("file"), Some(p)) => Backend::File(p.with_file_name("secrets.json")),
            _ => Backend::Keyring,
        };
        Self::load_with(path, backend)
    }

    /// A store that keeps secrets in a plain file (tests, headless servers).
    pub fn load_with_file_secrets(path: &Path) -> Self {
        Self::load_with(
            Some(path.to_path_buf()),
            Backend::File(path.with_file_name("secrets.json")),
        )
    }

    fn load_with(path: Option<PathBuf>, backend: Backend) -> Self {
        let profiles = path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|t| serde_json::from_str::<FileFormat>(&t).ok())
            .map(|f| {
                f.profiles
                    .into_iter()
                    .map(|p| (p.name.clone(), p))
                    .collect()
            })
            .unwrap_or_default();
        Store {
            path,
            profiles,
            backend,
        }
    }

    pub fn secret_backend_name(&self) -> &'static str {
        match self.backend {
            Backend::File(_) => "secrets file (LANSCOPE_SECRETS=file)",
            Backend::Keyring if cfg!(windows) => "Windows Credential Manager",
            Backend::Keyring if cfg!(target_os = "macos") => "macOS Keychain",
            Backend::Keyring => "Secret Service keyring",
        }
    }

    pub fn profiles(&self) -> impl Iterator<Item = &Profile> {
        self.profiles.values()
    }

    pub fn get(&self, name: &str) -> Option<&Profile> {
        self.profiles.get(name)
    }

    pub fn of_kind(&self, kind: Kind) -> impl Iterator<Item = &Profile> {
        self.profiles.values().filter(move |p| p.kind == kind)
    }

    fn save_profiles(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let f = FileFormat {
            version: 1,
            profiles: self.profiles.values().cloned().collect(),
        };
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&f)?)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Add or replace a profile. Secrets that are `None` are left as they were.
    pub fn save(&mut self, profile: Profile, secrets: &Secrets) -> Result<()> {
        if profile.name.is_empty() {
            bail!("the profile needs a name");
        }
        if profile.username.is_empty() && profile.kind != Kind::Ssh {
            bail!("the profile needs a user name");
        }
        if let Some(p) = &secrets.password {
            self.set_secret(&profile.name, "password", p)?;
        }
        if let Some(p) = &secrets.privacy {
            self.set_secret(&profile.name, "privacy", p)?;
        }
        self.profiles.insert(profile.name.clone(), profile);
        self.save_profiles()
    }

    pub fn remove(&mut self, name: &str) -> Result<bool> {
        if self.profiles.remove(name).is_none() {
            return Ok(false);
        }
        for field in ["password", "privacy"] {
            let _ = self.delete_secret(name, field);
        }
        self.save_profiles()?;
        Ok(true)
    }

    /// Read a profile's secrets. Missing secrets are `None`.
    pub fn secrets(&self, name: &str) -> Result<Secrets> {
        if !self.profiles.contains_key(name) {
            bail!("no saved credential named '{name}'");
        }
        Ok(Secrets {
            password: self.get_secret(name, "password")?,
            privacy: self.get_secret(name, "privacy")?,
        })
    }

    /// SNMP security settings for an SNMPv3 profile, with its passphrases.
    pub fn snmp_security(&self, name: &str) -> Result<crate::snmp::Security> {
        let p = self
            .get(name)
            .ok_or_else(|| anyhow!("no saved credential named '{name}'"))?;
        if p.kind != Kind::Snmpv3 {
            bail!("'{name}' is a {} credential, not SNMPv3", p.kind.label());
        }
        let s = self.secrets(name)?;
        Ok(crate::snmp::Security::V3(crate::snmp::V3 {
            user: p.username.clone(),
            auth: p.snmp_auth,
            auth_pass: s.password.unwrap_or_default(),
            privacy: p.snmp_privacy,
            priv_pass: s.privacy.unwrap_or_default(),
        }))
    }

    // ── secret backends ─────────────────────────────────────────────────────

    fn account(name: &str, field: &str) -> String {
        format!("{name}/{field}")
    }

    fn keyring_hint(e: impl std::fmt::Display) -> anyhow::Error {
        if cfg!(any(windows, target_os = "macos")) {
            anyhow!("credential store error: {e}")
        } else {
            anyhow!(
                "no usable Secret Service keyring ({e}). On a headless machine set \
                 LANSCOPE_SECRETS=file to keep secrets in a private file instead"
            )
        }
    }

    fn set_secret(&self, name: &str, field: &str, value: &str) -> Result<()> {
        match &self.backend {
            Backend::Keyring => keyring::Entry::new(SERVICE, &Self::account(name, field))
                .and_then(|e| e.set_password(value))
                .map_err(Self::keyring_hint),
            Backend::File(path) => {
                let mut map = read_secret_file(path)?;
                map.insert(Self::account(name, field), value.to_string());
                write_secret_file(path, &map)
            }
        }
    }

    fn get_secret(&self, name: &str, field: &str) -> Result<Option<String>> {
        match &self.backend {
            Backend::Keyring => {
                let entry = keyring::Entry::new(SERVICE, &Self::account(name, field))
                    .map_err(Self::keyring_hint)?;
                match entry.get_password() {
                    Ok(p) => Ok(Some(p)),
                    Err(keyring::Error::NoEntry) => Ok(None),
                    Err(e) => Err(Self::keyring_hint(e)),
                }
            }
            Backend::File(path) => Ok(read_secret_file(path)?
                .get(&Self::account(name, field))
                .cloned()),
        }
    }

    fn delete_secret(&self, name: &str, field: &str) -> Result<()> {
        match &self.backend {
            Backend::Keyring => {
                let entry = keyring::Entry::new(SERVICE, &Self::account(name, field))
                    .map_err(Self::keyring_hint)?;
                match entry.delete_credential() {
                    Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                    Err(e) => Err(Self::keyring_hint(e)),
                }
            }
            Backend::File(path) => {
                let mut map = read_secret_file(path)?;
                map.remove(&Self::account(name, field));
                write_secret_file(path, &map)
            }
        }
    }
}

fn read_secret_file(path: &Path) -> Result<BTreeMap<String, String>> {
    match std::fs::read_to_string(path) {
        Ok(t) => serde_json::from_str(&t).with_context(|| format!("reading {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(e.into()),
    }
}

fn write_secret_file(path: &Path, map: &BTreeMap<String, String>) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let data = serde_json::to_vec_pretty(map)?;
    let tmp = path.with_extension("json.tmp");
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        use std::io::Write;
        opts.open(&tmp)?.write_all(&data)?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_and_file_secrets() {
        let dir = std::env::temp_dir().join(format!("lanscope-cred-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("credentials.json");
        let mut s = Store::load_with_file_secrets(&path);
        let mut p = Profile::new("core-switch", Kind::Snmpv3, "monitor");
        p.snmp_auth = AuthProtocol::Sha256;
        s.save(
            p.clone(),
            &Secrets {
                password: Some("authpass123".into()),
                privacy: Some("privpass123".into()),
            },
        )
        .unwrap();

        // Passwords are not in the profile file.
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("core-switch") && !text.contains("authpass123"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("secrets.json"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "secrets file must be private");
        }

        let s = Store::load_with_file_secrets(&path);
        assert_eq!(s.get("core-switch"), Some(&p));
        let sec = s.secrets("core-switch").unwrap();
        assert_eq!(sec.password.as_deref(), Some("authpass123"));
        assert_eq!(sec.privacy.as_deref(), Some("privpass123"));

        // Saving without secrets keeps the old ones.
        let mut s = s;
        s.save(p.clone(), &Secrets::default()).unwrap();
        assert!(s.secrets("core-switch").unwrap().password.is_some());

        assert!(s.remove("core-switch").unwrap());
        assert!(s.secrets("core-switch").is_err());
        assert!(!std::fs::read_to_string(dir.join("secrets.json"))
            .unwrap()
            .contains("authpass123"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
