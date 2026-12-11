//! Shared preference and launcher primitives. Templates are argv, never shell commands.
use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomClient {
    pub id: String,
    pub name: String,
    pub path: String,
    pub args: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ProtocolClients {
    pub default: String,
    pub custom: Vec<CustomClient>,
    /// Optional executable override per built-in client id (e.g. `putty`).
    pub paths: BTreeMap<String, String>,
}

impl Default for ProtocolClients {
    fn default() -> Self {
        Self {
            default: "auto".into(),
            custom: Vec::new(),
            paths: BTreeMap::new(),
        }
    }
}

impl ProtocolClients {
    /// User-configured executable for a built-in client, if one is set.
    pub fn configured_path(&self, builtin_id: &str) -> Option<String> {
        self.paths
            .get(builtin_id)
            .map(|path| path.trim().trim_matches('"').trim().to_string())
            .filter(|path| !path.is_empty())
    }
}

/// Built-in launcher ids per protocol (normalized: `http`/`https` map to web).
pub fn builtin_launcher_ids(proto: &str) -> &'static [&'static str] {
    match proto.trim().to_ascii_lowercase().as_str() {
        "ssh" => &["putty", "openssh", "html5"],
        "rdp" => &["mstsc"],
        "vnc" => &["vncviewer"],
        "http" | "https" | "web" => &["system"],
        _ => &[],
    }
}

impl ClientPreferences {
    pub fn for_proto(&self, proto: &str) -> Option<&ProtocolClients> {
        match proto.trim().to_ascii_lowercase().as_str() {
            "ssh" => Some(&self.ssh),
            "rdp" => Some(&self.rdp),
            "vnc" => Some(&self.vnc),
            "http" | "https" | "web" => Some(&self.web),
            _ => None,
        }
    }

    /// Configured executable path for `builtin_id` of `proto`.
    pub fn builtin_path(&self, proto: &str, builtin_id: &str) -> Option<String> {
        self.for_proto(proto)?.configured_path(builtin_id)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ClientPreferences {
    pub ssh: ProtocolClients,
    pub rdp: ProtocolClients,
    pub vnc: ProtocolClients,
    pub web: ProtocolClients,
}

impl Default for ClientPreferences {
    fn default() -> Self {
        Self {
            ssh: ProtocolClients::default(),
            rdp: ProtocolClients::default(),
            vnc: ProtocolClients::default(),
            web: ProtocolClients {
                default: "system".into(),
                ..Default::default()
            },
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AppPreferences {
    pub launcher: Option<String>,
    pub credential_id: Option<i64>,
}

pub type PerAppPreferences = BTreeMap<String, AppPreferences>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct GeneralPreferences {
    pub autostart: bool,
    pub toast: bool,
    pub open_manager_on_start: bool,
    pub log_level: String,
}

impl Default for GeneralPreferences {
    fn default() -> Self {
        Self {
            autostart: true,
            toast: true,
            open_manager_on_start: false,
            log_level: "info".into(),
        }
    }
}

pub fn preferences_version() -> u32 {
    2
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LauncherChoice {
    Auto,
    BuiltIn(&'static str),
    Custom(CustomClient),
}

/// Invalid/stale choices fall through; an explicit `auto` stops resolution.
pub fn resolve_launcher(
    prefs: &crate::state::TrayPreferences,
    app_type: &str,
    app_id: &str,
) -> LauncherChoice {
    let Some(clients) = prefs.clients.for_proto(app_type) else {
        return LauncherChoice::Auto;
    };
    let builtins = builtin_launcher_ids(app_type);
    let parse = |choice: &str| {
        let choice = choice.trim();
        if choice == "auto" {
            return Some(LauncherChoice::Auto);
        }
        if let Some(id) = choice.strip_prefix("custom:") {
            return clients
                .custom
                .iter()
                .find(|c| c.id == id)
                .cloned()
                .map(LauncherChoice::Custom);
        }
        builtins
            .iter()
            .find(|&&id| id == choice)
            .map(|&id| LauncherChoice::BuiltIn(id))
    };
    prefs
        .per_app
        .get(app_id)
        .and_then(|p| p.launcher.as_deref())
        .and_then(parse)
        .or_else(|| parse(&clients.default))
        .unwrap_or(LauncherChoice::Auto)
}

#[derive(Debug, Clone, Default)]
pub struct ArgContext {
    pub host: Option<String>,
    pub port: Option<u32>,
    pub user: Option<String>,
    pub url: Option<String>,
    pub app_id: String,
    pub session_id: String,
    pub password_file: Option<String>,
}

/// Split template syntax first, then substitute: context values can never inject
/// extra argv entries or quotes. Backslashes are literal Windows path separators,
/// except `\"` inside double quotes, which represents a literal quote.
pub fn render_args(template: &str, ctx: &ArgContext) -> Result<Vec<String>> {
    let mut chars = template.chars().peekable();
    let mut args = Vec::new();
    let mut arg = String::new();
    let mut quoted = false;
    let mut started = false;
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                quoted = !quoted;
                started = true;
            }
            '\\' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                arg.push('"');
                started = true;
            }
            c if c.is_whitespace() && !quoted => {
                if started {
                    args.push(std::mem::take(&mut arg));
                    started = false;
                }
            }
            '{' => {
                let mut key = String::new();
                loop {
                    match chars.next() {
                        Some('}') => break,
                        Some(c) => key.push(c),
                        None => bail!("unclosed argument placeholder"),
                    }
                }
                let value = match key.as_str() {
                    "host" => ctx
                        .host
                        .clone()
                        .filter(|v| !v.is_empty())
                        .context("host required by template")?,
                    "port" => ctx.port.context("port required by template")?.to_string(),
                    "user" => ctx.user.clone().unwrap_or_default(),
                    "url" => ctx
                        .url
                        .clone()
                        .filter(|v| !v.is_empty())
                        .context("url required by template")?,
                    "app_id" if !ctx.app_id.is_empty() => ctx.app_id.clone(),
                    "session_id" if !ctx.session_id.is_empty() => ctx.session_id.clone(),
                    "app_id" | "session_id" => bail!("{key} required by template"),
                    "password_file" => ctx.password_file.clone().unwrap_or_default(),
                    _ => bail!("unknown argument placeholder"),
                };
                arg.push_str(&value);
                started = true;
            }
            '}' => bail!("unmatched closing placeholder brace"),
            _ => {
                arg.push(c);
                started = true;
            }
        }
    }
    if quoted {
        bail!("unclosed double quote in argument template");
    }
    if started {
        args.push(arg);
    }
    Ok(args)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetectedClient {
    pub proto: String,
    pub id: String,
    pub name: String,
    pub path: String,
}

#[cfg(not(target_os = "windows"))]
pub fn detect_installed_clients() -> Vec<DetectedClient> {
    Vec::new()
}

#[cfg(target_os = "windows")]
pub fn detect_installed_clients() -> Vec<DetectedClient> {
    use std::{env, path::PathBuf};
    // Each candidate is relative to one of the standard install roots, or PATH.
    let specs: &[(&str, &str, &str, &[&str])] = &[
        ("ssh", "putty", "PuTTY", &["PuTTY/putty.exe", "putty.exe"]),
        (
            "ssh",
            "openssh",
            "OpenSSH",
            &["System32/OpenSSH/ssh.exe", "ssh.exe"],
        ),
        (
            "ssh",
            "wt",
            "Windows Terminal",
            &["Microsoft/WindowsApps/wt.exe", "wt.exe"],
        ),
        (
            "ssh",
            "termius",
            "Termius",
            &[
                "Programs/Termius/Termius.exe",
                "Termius/Termius.exe",
                "Termius.exe",
            ],
        ),
        (
            "ssh",
            "mobaxterm",
            "MobaXterm",
            &["Mobatek/MobaXterm/MobaXterm.exe", "MobaXterm.exe"],
        ),
        (
            "ssh",
            "winscp",
            "WinSCP",
            &["WinSCP/WinSCP.exe", "WinSCP.exe"],
        ),
        (
            "rdp",
            "mstsc",
            "Remote Desktop",
            &["System32/mstsc.exe", "mstsc.exe"],
        ),
        (
            "vnc",
            "tightvnc",
            "TightVNC Viewer",
            &["TightVNC/tvnviewer.exe", "tvnviewer.exe"],
        ),
        (
            "vnc",
            "realvnc",
            "RealVNC Viewer",
            &["RealVNC/VNC Viewer/vncviewer.exe", "vncviewer.exe"],
        ),
        (
            "web",
            "edge",
            "Microsoft Edge",
            &["Microsoft/Edge/Application/msedge.exe", "msedge.exe"],
        ),
        (
            "web",
            "chrome",
            "Google Chrome",
            &["Google/Chrome/Application/chrome.exe", "chrome.exe"],
        ),
    ];
    let mut roots: Vec<PathBuf> = [
        "ProgramFiles",
        "ProgramFiles(x86)",
        "LOCALAPPDATA",
        "SystemRoot",
    ]
    .iter()
    .filter_map(env::var_os)
    .map(PathBuf::from)
    .collect();
    if let Some(path) = env::var_os("PATH") {
        roots.extend(env::split_paths(&path));
    }
    specs
        .iter()
        .filter_map(|(proto, id, name, candidates)| {
            let path = roots
                .iter()
                .flat_map(|root| candidates.iter().map(move |c| root.join(c)))
                .find(|p| p.is_file())?;
            Some(DetectedClient {
                proto: (*proto).into(),
                id: (*id).into(),
                name: (*name).into(),
                path: path.to_string_lossy().into_owned(),
            })
        })
        .collect()
}

/// Same-directory temporary file + atomic replacement; never remove the old file
/// first. Windows rename alone cannot replace an existing destination.
pub(crate) fn save_preferences(path: &Path, prefs: &crate::state::TrayPreferences) -> Result<()> {
    use std::{
        fs,
        io::Write,
        sync::atomic::{AtomicU64, Ordering},
    };
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let parent = path.parent().context("preferences path has no parent")?;
    fs::create_dir_all(parent)?;
    let temp = parent.join(format!(
        ".ztna-preferences-{}-{}.tmp",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        let mut v2 = prefs.clone();
        v2.version = preferences_version();
        file.write_all(&serde_json::to_vec_pretty(&v2)?)?;
        file.sync_all()?;
        drop(file);
        #[cfg(not(target_os = "windows"))]
        fs::rename(&temp, path)?;
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::ffi::OsStrExt;
            use windows::{
                core::PCWSTR,
                Win32::Storage::FileSystem::{
                    MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
                },
            };
            let src: Vec<u16> = temp.as_os_str().encode_wide().chain(Some(0)).collect();
            let dst: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            unsafe {
                MoveFileExW(
                    PCWSTR(src.as_ptr()),
                    PCWSTR(dst.as_ptr()),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )?;
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result.context("atomically save tray preferences")
}

#[cfg(test)]
#[path = "prefs_tests.rs"]
mod tests;
