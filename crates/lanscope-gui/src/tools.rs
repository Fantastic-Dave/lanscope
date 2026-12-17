//! User-defined "Open with" tools, like SoftPerfect's custom tools.
//!
//! A tool is a command line with placeholders: `{ip}`, `{host}` (name or IP) and `{mac}`.
//! The command is split into arguments *before* the placeholders are filled in and is
//! run directly, never through a shell, so a hostile host name from the network can't
//! inject commands. Host names are also restricted to safe characters.

use lanscope_core::Host;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tool {
    pub name: String,
    pub command: String,
}

fn on_path(cmd: &str) -> bool {
    let exe = if cfg!(windows) {
        format!("{cmd}.exe")
    } else {
        cmd.to_string()
    };
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(&exe).is_file()))
}

pub fn defaults() -> Vec<Tool> {
    let mut tools = base_defaults();
    if on_path("nmap") {
        let command = if cfg!(windows) {
            "cmd /c start \"Nmap {ip}\" cmd /k nmap -sV -T4 {ip}"
        } else if cfg!(target_os = "macos") {
            "open -a Terminal.app --args nmap -sV -T4 {ip}"
        } else {
            "x-terminal-emulator -e nmap -sV -T4 {ip}"
        };
        tools.push(Tool {
            name: "Nmap service scan".into(),
            command: command.into(),
        });
    }
    tools
}

fn base_defaults() -> Vec<Tool> {
    let t = |name: &str, command: &str| Tool {
        name: name.into(),
        command: command.into(),
    };
    if cfg!(windows) {
        vec![
            t(
                "Ping (continuous)",
                "cmd /c start \"Ping {ip}\" ping -t {ip}",
            ),
            t(
                "Traceroute",
                "cmd /c start \"Tracert {ip}\" cmd /k tracert {ip}",
            ),
            t("Telnet", "cmd /c start \"Telnet {ip}\" telnet {ip}"),
        ]
    } else if cfg!(target_os = "macos") {
        vec![t("Open in Finder (AFP/SMB)", "open smb://{ip}/")]
    } else {
        vec![
            t("Ping (terminal)", "x-terminal-emulator -e ping {ip}"),
            t(
                "Traceroute (terminal)",
                "x-terminal-emulator -e traceroute {ip}",
            ),
        ]
    }
}

/// Split a command line on whitespace, keeping "double quoted" parts together.
/// Backslashes are literal so Windows paths work.
pub fn split_args(cmd: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut has_token = false;
    for c in cmd.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                has_token = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if has_token {
                    args.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            c => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        args.push(cur);
    }
    args
}

fn safe_name(s: &str) -> Option<String> {
    let ok = !s.is_empty()
        && s.len() <= 253
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    ok.then(|| s.to_string())
}

/// The program and arguments a tool would run for `h`.
pub fn expand(tool: &Tool, h: &Host) -> Option<Vec<String>> {
    let ip = h.ip.to_string();
    let host = h
        .hostname
        .as_deref()
        .or(h.mdns_name.as_deref())
        .or(h.netbios_name.as_deref())
        .and_then(safe_name)
        .unwrap_or_else(|| ip.clone());
    let mac = h.mac.map(|m| m.to_string()).unwrap_or_default();
    let args: Vec<String> = split_args(&tool.command)
        .into_iter()
        .map(|a| {
            a.replace("{ip}", &ip)
                .replace("{host}", &host)
                .replace("{mac}", &mac)
        })
        .collect();
    (!args.is_empty()).then_some(args)
}

pub fn run(tool: &Tool, h: &Host) -> std::io::Result<()> {
    let args = expand(tool, h).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "the tool has no command")
    })?;
    let mut cmd = std::process::Command::new(&args[0]);
    cmd.args(&args[1..])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    cmd.spawn().map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitting() {
        assert_eq!(
            split_args(r#"cmd /c start "Ping {ip}" ping -t {ip}"#),
            vec!["cmd", "/c", "start", "Ping {ip}", "ping", "-t", "{ip}"]
        );
        assert_eq!(
            split_args(r#""C:\Program Files\PuTTY\putty.exe" -ssh {ip}"#),
            vec![r"C:\Program Files\PuTTY\putty.exe", "-ssh", "{ip}"]
        );
        assert_eq!(split_args(r#"echo """#), vec!["echo", ""]);
        assert!(split_args("   ").is_empty());
    }

    #[test]
    fn expansion_is_injection_safe() {
        let mut h = Host::new("192.168.1.5".parse().unwrap());
        h.hostname = Some("evil;rm -rf ~".into());
        let tool = Tool {
            name: "ssh".into(),
            command: "ssh admin@{host}".into(),
        };
        // Unsafe names fall back to the IP, and no shell is ever involved.
        assert_eq!(expand(&tool, &h).unwrap(), vec!["ssh", "admin@192.168.1.5"]);
        h.hostname = Some("nas.lan".into());
        h.set_mac("00:11:22:33:44:55".parse().unwrap());
        let tool = Tool {
            name: "x".into(),
            command: "wol-tool {mac} --name {host}".into(),
        };
        assert_eq!(
            expand(&tool, &h).unwrap(),
            vec!["wol-tool", "00:11:22:33:44:55", "--name", "nas.lan"]
        );
    }
}
