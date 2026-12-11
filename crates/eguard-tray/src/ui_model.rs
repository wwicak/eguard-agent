//! Platform-neutral view-model logic for the ZTNA manager window.
//!
//! Everything here is pure (no I/O) so it can be unit-tested on any host; the
//! Windows-only `ui.rs` gathers inputs from disk and delegates to these helpers.

use std::collections::HashSet;
use std::net::IpAddr;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

use crate::state::{
    render_args, AppPreferences, ArgContext, BookmarkEntry, LauncherChoice, ProtocolClients,
    TrayPreferences,
};

/// Account the user may pick in "Connect with…" (server `credentials[]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialOption {
    pub id: i64,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub credential_type: String,
}

/// Optional server fields that `BookmarkEntry` does not (yet) model. Parsed from
/// the same bookmark cache so absence is tolerated.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct BookmarkExtras {
    #[serde(default)]
    pub app_id: String,
    #[serde(default)]
    pub credentials: Vec<CredentialOption>,
    #[serde(default)]
    pub credential_id: Option<i64>,
    #[serde(default)]
    pub policy_decision: Option<String>,
    #[serde(default)]
    pub policy_reason: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct BookmarkExtrasFile {
    #[serde(default)]
    pub bookmarks: Vec<BookmarkExtras>,
}

/// Bookmark as rendered by the manager. Flattened so existing JS keeps working.
#[derive(Debug, Clone, Serialize)]
pub struct UiApp {
    #[serde(flatten)]
    pub bookmark: BookmarkEntry,
    pub protocol: String,
    pub favorite: bool,
    pub last_launched_at_unix: Option<i64>,
    pub credentials: Vec<CredentialOption>,
    pub default_credential_id: Option<i64>,
    pub policy_decision: Option<String>,
    pub policy_reason: Option<String>,
    pub denied: bool,
    /// Effective launcher (`auto`, built-in id or `custom:<id>`) from preferences.
    pub launcher: String,
}

/// Manual credential entry in "Connect with…" (no PAM credential injection).
pub const MANUAL_CREDENTIAL_ID: i64 = 0;
/// "Connect with…" value meaning "no override, use preferences".
pub const DEFAULT_LAUNCHER: &str = "default";

pub fn normalize_proto(app_type: &str) -> &'static str {
    match app_type.trim().to_ascii_lowercase().as_str() {
        "ssh" => "ssh",
        "rdp" => "rdp",
        "vnc" => "vnc",
        "web" | "http" | "https" => "web",
        _ => "other",
    }
}

/// Built-in launcher ids per protocol (mirrors `prefs::resolve_launcher`).
pub fn builtin_launchers(proto: &str) -> &'static [&'static str] {
    crate::prefs::builtin_launcher_ids(proto)
}

pub fn launcher_value(choice: &LauncherChoice) -> String {
    match choice {
        LauncherChoice::Auto => "auto".to_string(),
        LauncherChoice::BuiltIn(id) => (*id).to_string(),
        LauncherChoice::Custom(client) => format!("custom:{}", client.id),
    }
}

pub fn is_denied(policy_decision: Option<&str>) -> bool {
    policy_decision.is_some_and(|value| value.trim().eq_ignore_ascii_case("deny"))
}

/// Server `credentials[]` wins; otherwise the legacy single `credential_id`.
pub fn credential_options(
    extras: Option<&BookmarkExtras>,
    fallback_credential_id: Option<i64>,
    user_hint: Option<&str>,
) -> (Vec<CredentialOption>, Option<i64>) {
    let listed = extras.map(|e| e.credentials.clone()).unwrap_or_default();
    let default_id = extras
        .and_then(|e| e.credential_id)
        .or(fallback_credential_id)
        .or_else(|| listed.first().map(|c| c.id));
    if !listed.is_empty() {
        return (listed, default_id);
    }
    let options = default_id
        .map(|id| {
            vec![CredentialOption {
                id,
                label: "Default account".to_string(),
                username: user_hint.unwrap_or_default().to_string(),
                credential_type: String::new(),
            }]
        })
        .unwrap_or_default();
    (options, default_id)
}

/// Builds the view list: favorites first (in favorite order), then recently
/// launched (newest first), then the rest in server order.
pub fn build_ui_apps(
    bookmarks: Vec<BookmarkEntry>,
    extras: &[BookmarkExtras],
    prefs: &TrayPreferences,
    fallback_credential_id: impl Fn(&BookmarkEntry) -> Option<i64>,
) -> Vec<UiApp> {
    let mut apps: Vec<UiApp> = bookmarks
        .into_iter()
        .map(|bookmark| {
            let extra = extras.iter().find(|e| e.app_id == bookmark.app_id);
            let (credentials, default_credential_id) = credential_options(
                extra,
                fallback_credential_id(&bookmark),
                bookmark.user_hint.as_deref(),
            );
            let policy_decision = extra.and_then(|e| e.policy_decision.clone());
            let launcher = launcher_value(&crate::state::resolve_launcher(
                prefs,
                &bookmark.app_type,
                &bookmark.app_id,
            ));
            UiApp {
                protocol: normalize_proto(&bookmark.app_type).to_string(),
                favorite: prefs.is_favorite(&bookmark.app_id),
                last_launched_at_unix: prefs
                    .recent_launches
                    .iter()
                    .find(|r| r.app_id == bookmark.app_id)
                    .map(|r| r.launched_at_unix),
                credentials,
                default_credential_id,
                denied: is_denied(policy_decision.as_deref()),
                policy_decision,
                policy_reason: extra.and_then(|e| e.policy_reason.clone()),
                launcher,
                bookmark,
            }
        })
        .collect();
    let rank = |app: &UiApp| -> (u8, usize) {
        let id = &app.bookmark.app_id;
        if let Some(pos) = prefs.favorite_app_ids.iter().position(|f| f == id) {
            return (0, pos);
        }
        if let Some(pos) = prefs.recent_launches.iter().position(|r| &r.app_id == id) {
            return (1, pos);
        }
        (2, 0)
    };
    // Stable sort keeps server order inside the "rest" group.
    apps.sort_by_key(|app| rank(app));
    apps
}

pub fn set_favorite(prefs: &mut TrayPreferences, app_id: &str, favorite: bool) {
    if prefs.is_favorite(app_id) != favorite {
        prefs.toggle_favorite(app_id);
    }
}

/// Persists a "Remember for this app" choice. `default` + no credential clears it.
pub fn remember_app_choice(
    prefs: &mut TrayPreferences,
    app_id: &str,
    launcher: &str,
    credential_id: Option<i64>,
) {
    let launcher = launcher.trim();
    let launcher =
        (!launcher.is_empty() && launcher != DEFAULT_LAUNCHER).then(|| launcher.to_string());
    if launcher.is_none() && credential_id.is_none() {
        prefs.per_app.remove(app_id);
        return;
    }
    prefs.per_app.insert(
        app_id.to_string(),
        AppPreferences {
            launcher,
            credential_id,
        },
    );
}

/// Launcher field for a one-shot "Connect with…" request. Server-enforced
/// bastion launchers are kept (only switched between bastion flavours).
pub fn effective_launcher_override(current: Option<&str>, chosen: &str) -> Option<String> {
    let chosen = chosen.trim();
    if chosen.is_empty() || chosen == DEFAULT_LAUNCHER {
        return current.map(str::to_string);
    }
    let current_norm = current.unwrap_or_default().trim().to_ascii_lowercase();
    if current_norm.starts_with("bastion") {
        return Some(match chosen {
            "html5" => "bastion_web".to_string(),
            _ => current_norm,
        });
    }
    Some(chosen.to_string())
}

fn is_valid_choice(proto: &str, clients: &ProtocolClients, choice: &str) -> bool {
    let choice = choice.trim();
    choice == "auto"
        || builtin_launchers(proto).contains(&choice)
        || choice
            .strip_prefix("custom:")
            .is_some_and(|id| clients.custom.iter().any(|c| c.id == id))
}

fn valid_custom_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Validates preferences coming from the Settings page before saving.
pub fn validate_preferences(prefs: &TrayPreferences) -> Result<()> {
    let probe = ArgContext {
        host: Some("host.example".into()),
        port: Some(22),
        user: Some("user".into()),
        url: Some("https://host.example/".into()),
        app_id: "app".into(),
        session_id: "session".into(),
        password_file: Some("pw.txt".into()),
    };
    for (proto, clients) in [
        ("ssh", &prefs.clients.ssh),
        ("rdp", &prefs.clients.rdp),
        ("vnc", &prefs.clients.vnc),
        ("web", &prefs.clients.web),
    ] {
        let mut seen = HashSet::new();
        for client in &clients.custom {
            if !valid_custom_id(&client.id) {
                bail!(
                    "{proto}: custom client id `{}` is invalid (use letters, digits, - _ .)",
                    client.id
                );
            }
            if !seen.insert(client.id.as_str()) {
                bail!("{proto}: duplicate custom client id `{}`", client.id);
            }
            if client.name.trim().is_empty() {
                bail!("{proto}: custom client `{}` needs a name", client.id);
            }
            if client.path.trim().is_empty() {
                bail!(
                    "{proto}: custom client `{}` needs an executable path",
                    client.name
                );
            }
            if let Err(err) = render_args(&client.args, &probe) {
                bail!("{proto}: arguments of `{}` are invalid: {err}", client.name);
            }
        }
        for (id, path) in &clients.paths {
            if !builtin_launchers(proto).contains(&id.as_str()) {
                bail!("{proto}: `{id}` is not a built-in client, so it cannot have a path");
            }
            if path.trim().trim_matches('"').trim().is_empty() {
                bail!("{proto}: path for `{id}` is empty");
            }
        }
        if !is_valid_choice(proto, clients, &clients.default) {
            bail!(
                "{proto}: default client `{}` is not available",
                clients.default
            );
        }
    }
    if !matches!(
        prefs.general.log_level.as_str(),
        "error" | "warn" | "info" | "debug" | "trace"
    ) {
        bail!("log level `{}` is invalid", prefs.general.log_level);
    }
    Ok(())
}

/// Controller endpoint from agent.conf `server_addr` (`host:port`, URL or bare host).
pub fn parse_server_endpoint(raw: &str) -> Option<(String, u16)> {
    let raw = raw.trim();
    let (rest, default_port) = if let Some(rest) = raw.strip_prefix("https://") {
        (rest, 443)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        (rest, 80)
    } else {
        (raw, 443)
    };
    let authority = rest.split('/').next().unwrap_or_default().trim();
    if authority.is_empty() {
        return None;
    }
    if let Some(v6) = authority.strip_prefix('[') {
        let (host, tail) = v6.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(port) => port.parse().ok()?,
            None => default_port,
        };
        return Some((host.to_string(), port));
    }
    if authority.parse::<IpAddr>().is_ok() {
        return Some((authority.to_string(), default_port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() => Some((host.to_string(), port.parse().ok()?)),
        Some(_) => None,
        None => Some((authority.to_string(), default_port)),
    }
}

/// Parses `wg show all latest-handshakes` (`iface\tpubkey\tunix`) into ages.
/// A zero timestamp means "never" and yields `None`.
pub fn parse_wg_handshakes(output: &str, now_unix: i64) -> Vec<(String, Option<i64>)> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let iface = parts.next()?;
            let _peer = parts.next()?;
            let ts: i64 = parts.next()?.parse().ok()?;
            Some((
                iface.to_string(),
                (ts > 0).then(|| now_unix.saturating_sub(ts).max(0)),
            ))
        })
        .collect()
}

/// Gateway is considered reachable when a handshake happened in the last 3 minutes.
pub fn gateway_handshake_ok(handshakes: &[(String, Option<i64>)]) -> bool {
    handshakes
        .iter()
        .any(|(_, age)| age.is_some_and(|age| age <= 180))
}

/// Distinct bookmark target hosts worth resolving (no IP literals), bounded.
pub fn dns_targets(bookmarks: &[BookmarkEntry], limit: usize) -> Vec<String> {
    let mut seen = HashSet::new();
    bookmarks
        .iter()
        .filter_map(|b| b.target_host.as_deref())
        .map(str::trim)
        .filter(|host| !host.is_empty() && host.parse::<IpAddr>().is_err())
        .filter(|host| seen.insert(host.to_ascii_lowercase()))
        .take(limit)
        .map(str::to_string)
        .collect()
}

pub fn export_folder_name(now_unix: i64) -> String {
    format!("eGuard-logs-{now_unix}")
}

#[cfg(test)]
#[path = "ui_model_tests.rs"]
mod tests;
