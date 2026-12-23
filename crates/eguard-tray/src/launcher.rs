use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_os = "windows")]
use std::{os::windows::process::CommandExt, process::Stdio};

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

use agent_api::{agent_api_base_url, is_agent_auth_error, CredentialStore, SharedSettings};
use anyhow::{anyhow, Context, Result};
use pam::{
    launch_ssh_request, ApprovalStatusEnvelope, BastionSessionRecord, BastionSessionRequest,
    BrowserTerminalSessionRequest, CheckoutRequest, PamHttpClient, SecretString, SshLaunchRequest,
};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use url::Url;

use crate::app::open_external_url;
use crate::prefs::{self, ArgContext, CustomClient, LauncherChoice};
use crate::process::probe_launch;
use crate::protocol::LaunchRequest;
use crate::session_lifecycle::{
    app_has_other_live_launch, dead_launches, is_pending_approval_error, may_terminate_image,
    plan_disconnect,
};
use crate::state::TrayPreferences;
use crate::state::{
    clear_launch_request_entry, pam_launch_state_path, queue_tray_command,
    upsert_launch_request_entry, BookmarkEntry, BookmarkState, LaunchRequestEntry,
    LaunchRequestState, PamLaunchEntry, PamLaunchState, SessionState, TrayCommand,
};

/// Controller `proxy_mode` for a recorded RDP session rendered by Apache
/// Guacamole in the user's browser (no local RDP client involved).
pub const RDP_GUAC_BROWSER_MODE: &str = "rdp_guac_browser";

/// One browser-rendered bastion session started by this tray. Shared with the
/// agent service (`ztna-bastion-launches.json`), which ends the session on the
/// controller when the user disconnects. Never stores the launch URL or token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BastionLaunchEntry {
    pub session_id: String,
    pub app_id: String,
    pub mode: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub started_at_unix: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BastionLaunchState {
    #[serde(default)]
    pub entries: Vec<BastionLaunchEntry>,
}

fn bastion_launch_state_path() -> Result<PathBuf> {
    Ok(pam_launch_state_path()?.with_file_name("ztna-bastion-launches.json"))
}

impl BastionLaunchState {
    pub fn load_default() -> Result<Self> {
        let path = bastion_launch_state_path()?;
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("read {}", path.display()))?;
        serde_json::from_str(&raw).with_context(|| format!("parse {}", path.display()))
    }

    pub fn save_default(&self) -> Result<()> {
        let path = bastion_launch_state_path()?;
        let raw = serde_json::to_string_pretty(self)?;
        std::fs::write(&path, raw).with_context(|| format!("write {}", path.display()))
    }

    fn record(&mut self, entry: BastionLaunchEntry) {
        self.entries
            .retain(|existing| existing.session_id != entry.session_id);
        self.entries.push(entry);
    }
}

#[cfg(target_os = "windows")]
fn configure_hidden_console_command(cmd: &mut Command) {
    cmd.creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stderr(Stdio::null());
}

/// Run a future to completion from any thread. Launch work runs on plain worker
/// threads (no tokio runtime); `Handle::current()` there panics and silently kills
/// the launch. Inside a runtime thread fall back to block_in_place.
fn block_on_any<F: std::future::Future>(fut: F) -> F::Output {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => tokio::task::block_in_place(|| handle.block_on(fut)),
        Err(_) => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build tokio runtime")
            .block_on(fut),
    }
}

pub fn launch_bookmark(bookmark: &BookmarkEntry) -> Result<()> {
    let mut request = LaunchRequest::parse(&bookmark.launch_uri)
        .with_context(|| format!("parse launch uri for {}", bookmark.app_id))?;
    let preferences = TrayPreferences::load_default().unwrap_or_default();
    request.credential_id = select_credential(
        None,
        preferences
            .per_app
            .get(&bookmark.app_id)
            .and_then(|p| p.credential_id),
        request.credential_id,
    );
    info!(app_id = %bookmark.app_id, app_type = %request.app_type, target = %request.target, launcher = ?request.launcher, credential_id = ?request.credential_id, "launch bookmark requested");
    launch_with_session_fallback(&bookmark.app_id, &request)
}

pub fn launch_launch_request_with_session_fallback(request: &LaunchRequest) -> Result<()> {
    info!(app_id = %request.app_id, app_type = %request.app_type, target = %request.target, launcher = ?request.launcher, credential_id = ?request.credential_id, "launch request requested");
    launch_with_session_fallback(&request.app_id, request)
}

pub fn launch_launch_request(request: &LaunchRequest) -> Result<()> {
    let preferences = TrayPreferences::load_default().unwrap_or_default();
    let mut effective = request.clone();
    effective.credential_id = select_credential(
        request.credential_id,
        preferences
            .per_app
            .get(&request.app_id)
            .and_then(|p| p.credential_id),
        None,
    );
    let choice = resolve_request_launcher(&preferences, request);
    if let LauncherChoice::Custom(ref client) = choice {
        return launch_custom(&effective, client);
    }
    if let LauncherChoice::BuiltIn(client) = choice {
        effective.launcher = Some(client.to_string());
    }
    let request = &effective;
    if prefers_bastion_launcher(request) {
        return launch_bastion_session(request);
    }
    match normalized_app_type(&request.app_type).as_str() {
        "ssh" => launch_ssh(request),
        "rdp" => launch_rdp(request),
        "vnc" => launch_vnc(request),
        "web" | "https" | "http" => open_external_url(&request.target),
        other => Err(anyhow!("unsupported launch target `{other}`")),
    }
}

pub fn reconcile_pending_launch_requests() -> Result<()> {
    let state = LaunchRequestState::load_default()?;
    let waiting: Vec<_> = state
        .entries
        .into_iter()
        .filter(|entry| {
            entry.status.eq_ignore_ascii_case("waiting_for_approval")
                && (entry.checkout_id.unwrap_or_default() > 0
                    || entry
                        .challenge_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .is_some())
        })
        .collect();
    if waiting.is_empty() {
        return Ok(());
    }
    let base_url = match resolve_server_base_url() {
        Some(value) => value,
        None => return Ok(()),
    };
    let client = PamHttpClient::new(base_url)?;
    let envelope = match block_on_any(client.list_checkouts()) {
        Ok(envelope) => envelope,
        Err(err) => {
            // Only a re-enrollment helps, so stop polling these requests.
            if is_agent_auth_error(&err) {
                for entry in &waiting {
                    record_launch_failure(
                        &entry.app_id,
                        &entry.target,
                        entry.launcher.as_deref(),
                        &err,
                    );
                }
            }
            return Err(err);
        }
    };
    let bookmarks = BookmarkState::load_default()?;
    for entry in waiting {
        let checkout_status = if let Some(challenge_id) = entry
            .challenge_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            match block_on_any(client.approval_status(challenge_id)) {
                Ok(status) => status,
                Err(_) => continue,
            }
        } else {
            let Some(checkout_id) = entry.checkout_id else {
                continue;
            };
            let Some(checkout) = envelope
                .checkouts
                .iter()
                .find(|item| item.id == checkout_id)
            else {
                continue;
            };
            ApprovalStatusEnvelope {
                status: checkout.status.clone(),
                mfa_status: None,
                challenge_id: None,
                checkout: None,
                credential: None,
                reason: None,
            }
        };
        match checkout_status.status.trim().to_ascii_lowercase().as_str() {
            "active" | "granted" | "approved" | "consumed" => {
                if let Some(bookmark) = bookmarks
                    .bookmarks
                    .iter()
                    .find(|bookmark| bookmark.app_id == entry.app_id)
                    .cloned()
                {
                    let mut request = LaunchRequest::parse(&bookmark.launch_uri)
                        .with_context(|| format!("parse launch uri for {}", bookmark.app_id))?;
                    request.launcher = entry.launcher.clone();
                    let _ = clear_launch_request_entry(&entry.app_id);
                    if let Err(err) = launch_launch_request_with_session_fallback(&request) {
                        record_launch_failure(
                            &entry.app_id,
                            &entry.target,
                            entry.launcher.as_deref(),
                            &err,
                        );
                    }
                }
            }
            "denied" | "deny" | "expired" | "revoked" | "completed" => {
                let label = checkout_status
                    .mfa_status
                    .as_deref()
                    .filter(|value| !value.trim().is_empty())
                    .unwrap_or(checkout_status.status.as_str())
                    .trim()
                    .to_string();
                // The tunnel was opened while the request waited; close it.
                record_launch_failure(
                    &entry.app_id,
                    &entry.target,
                    entry.launcher.as_deref(),
                    &anyhow!("Request {}", label),
                );
            }
            _ => {}
        }
    }
    Ok(())
}

pub fn cleanup_pam_launch(checkout_id: i64) -> Result<()> {
    cleanup_pam_launch_with_reason(checkout_id, Some("manual_cleanup"))
}

pub fn cleanup_all_pam_launches() -> Result<()> {
    cleanup_all_pam_launches_with_reason(Some("manual_cleanup"))
}

pub fn reconcile_pam_launches_on_startup() -> Result<()> {
    cleanup_all_pam_launches_with_reason(Some("startup_recovery_cleanup"))
}

/// Disconnect one session row: clean up every local PAM launch of its
/// application and close the application's tunnel. Falls back to the legacy
/// per-session command only when the application cannot be resolved.
pub fn disconnect_session(session_id: &str) -> Result<()> {
    let sessions = SessionState::load_default().unwrap_or_default().sessions;
    let launches = PamLaunchState::load_default().unwrap_or_default().entries;
    let plan = plan_disconnect(session_id, &sessions, &launches);
    info!(session_id, plan = ?plan, "disconnecting session");
    for checkout_id in &plan.checkout_ids {
        if let Err(err) = cleanup_pam_launch(*checkout_id) {
            warn!(checkout_id, error = %err, "PAM cleanup during disconnect failed");
        }
    }
    if let Some(app_id) = plan.app_id {
        return queue_tray_command(TrayCommand::CloseApp { app_id });
    }
    match plan.fallback_session_id {
        Some(session_id) => queue_tray_command(TrayCommand::Disconnect { session_id }),
        None => Ok(()),
    }
}

/// Bookkeeping after a launch failed. A pending approval is not a failure.
/// Otherwise mark the launch request failed and release the tunnel that was
/// requested for it, unless a live PAM launch of the same app still uses it.
pub fn record_launch_failure(
    app_id: &str,
    target: &str,
    launcher: Option<&str>,
    error: &anyhow::Error,
) {
    let message = format!("{error:#}");
    if is_pending_approval_error(&message) {
        return;
    }
    let _ = upsert_launch_request_entry(LaunchRequestEntry::failed(
        app_id, target, launcher, message,
    ));
    let launches = PamLaunchState::load_default().unwrap_or_default().entries;
    if app_has_other_live_launch(&launches, app_id, &[], probe_launch) {
        return;
    }
    if let Err(err) = queue_tray_command(TrayCommand::CloseApp {
        app_id: app_id.to_string(),
    }) {
        warn!(app_id, error = %err, "queue CloseApp after failed launch failed");
    }
}

/// Reap recorded PAM launches whose client process is gone (e.g. the watcher
/// thread died with an earlier tray instance). Returns the number reaped.
pub fn prune_exited_pam_launches() -> usize {
    let entries = PamLaunchState::load_default().unwrap_or_default().entries;
    let dead = dead_launches(&entries, probe_launch);
    if dead.is_empty() {
        return 0;
    }
    for entry in &dead {
        remove_launch_artifacts(entry);
    }
    let ids: Vec<i64> = dead.iter().map(|entry| entry.checkout_id).collect();
    let released = release_pam_launches(&ids);
    let checkins: Vec<(String, i64)> = released
        .iter()
        .filter_map(|entry| Some((entry.base_url.clone()?, entry.checkout_id)))
        .collect();
    if !checkins.is_empty() {
        let spawned = thread::Builder::new()
            .name("pam-exit-checkin".into())
            .spawn(move || {
                for (base_url, checkout_id) in checkins {
                    pam_checkin(base_url, checkout_id, "client_exited");
                }
            });
        if let Err(err) = spawned {
            warn!(error = %err, "spawn PAM checkin thread failed");
        }
    }
    info!(count = released.len(), "pruned exited PAM launches");
    released.len()
}

/// Remove finished launches from the state file and close each affected
/// application's tunnel when no other live launch of it remains. Returns the
/// entries actually removed by this call, so the exit watcher and the periodic
/// prune never both check the same credential in.
fn release_pam_launches(checkout_ids: &[i64]) -> Vec<PamLaunchEntry> {
    let Ok(mut state) = PamLaunchState::load_default() else {
        return Vec::new();
    };
    let (removed, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut state.entries)
        .into_iter()
        .partition(|entry| checkout_ids.contains(&entry.checkout_id));
    state.entries = kept;
    if removed.is_empty() {
        return removed;
    }
    if let Err(err) = state.save_default() {
        warn!(error = %err, "save PAM launch state failed");
    }
    let mut apps: Vec<&str> = removed.iter().map(|entry| entry.app_id.as_str()).collect();
    apps.sort_unstable();
    apps.dedup();
    for app_id in apps.into_iter().filter(|app| !app.trim().is_empty()) {
        if app_has_other_live_launch(&state.entries, app_id, &[], probe_launch) {
            continue;
        }
        info!(app_id, "last PAM client exited; closing application tunnel");
        if let Err(err) = queue_tray_command(TrayCommand::CloseApp {
            app_id: app_id.to_string(),
        }) {
            warn!(app_id, error = %err, "queue CloseApp after client exit failed");
        }
    }
    removed
}

fn pam_checkin(base_url: String, checkout_id: i64, reason: &str) {
    let Ok(client) = PamHttpClient::new(base_url) else {
        return;
    };
    if let Err(err) = block_on_any(client.checkin(checkout_id, Some(reason))) {
        warn!(checkout_id, error = %err, "pam checkin failed");
    }
}

fn cleanup_pam_launch_with_reason(checkout_id: i64, reason: Option<&str>) -> Result<()> {
    let mut state = PamLaunchState::load_default()?;
    let entry = state
        .entries
        .iter()
        .find(|entry| entry.checkout_id == checkout_id)
        .cloned()
        .ok_or_else(|| anyhow!("pam launch `{checkout_id}` not found"))?;
    force_cleanup_entry(&entry, reason);
    state
        .entries
        .retain(|existing| existing.checkout_id != checkout_id);
    state.save_default()
}

fn cleanup_all_pam_launches_with_reason(reason: Option<&str>) -> Result<()> {
    let mut state = PamLaunchState::load_default()?;
    for entry in &state.entries {
        force_cleanup_entry(entry, reason);
    }
    state.entries.clear();
    state.save_default()
}

fn launch_with_session_fallback(app_id: &str, request: &LaunchRequest) -> Result<()> {
    // Without an API token no tunnel or checkout can be granted; fail now
    // instead of waiting for a tunnel that never comes up.
    enrolled_agent_id()?;
    // Bastion apps connect to the server broker; there is no local tunnel to wait for.
    if prefers_bastion_launcher(request) {
        return launch_launch_request(request);
    }
    match normalized_app_type(&request.app_type).as_str() {
        "web" | "https" | "http" => {
            let mut resolved = request.clone();
            resolved.target = wait_for_web_launch_target(app_id, &request.target);
            launch_launch_request(&resolved)
        }
        "ssh" | "rdp" | "vnc" => {
            let resolved = resolve_request_via_local_forward(app_id, request);
            launch_launch_request(&resolved)
        }
        _ => launch_launch_request(request),
    }
}

/// Explicit Connect-with selection wins, then remembered account, then bookmark default.
fn select_credential(
    explicit: Option<i64>,
    remembered: Option<i64>,
    default: Option<i64>,
) -> Option<i64> {
    explicit.or(remembered).or(default)
}

fn resolve_request_launcher(
    preferences: &TrayPreferences,
    request: &LaunchRequest,
) -> LauncherChoice {
    // Bastion is a legacy explicit server workflow, not a configurable local client.
    if prefers_bastion_launcher(request) {
        let _ = prefs::resolve_launcher(preferences, &request.app_type, &request.app_id);
        return LauncherChoice::Auto;
    }
    // Reuse the shared resolver for temporary Connect-with overrides too.
    let mut effective = preferences.clone();
    if let Some(launcher) = request.launcher.as_ref() {
        effective
            .per_app
            .entry(request.app_id.clone())
            .or_default()
            .launcher = Some(match launcher.trim() {
            "ssh" => "openssh".to_string(),
            "browser" | "web" => "html5".to_string(),
            _ => launcher.clone(),
        });
    }
    prefs::resolve_launcher(&effective, &request.app_type, &request.app_id)
}

fn custom_context(request: &LaunchRequest, user: Option<String>) -> ArgContext {
    ArgContext {
        host: Some(request.target.clone()),
        port: request.port.map(u32::from).or_else(|| {
            match normalized_app_type(&request.app_type).as_str() {
                "ssh" => Some(22),
                "rdp" => Some(3389),
                "vnc" => Some(5900),
                "https" => Some(443),
                "http" | "web" => Some(80),
                _ => None,
            }
        }),
        user,
        url: Some(request.target.clone()),
        app_id: request.app_id.clone(),
        session_id: SessionState::load_default()
            .ok()
            .and_then(|s| {
                s.sessions
                    .into_iter()
                    .find(|s| s.app_id == request.app_id && s.status.eq_ignore_ascii_case("active"))
            })
            .map(|s| s.session_id)
            .unwrap_or_default(),
        password_file: None,
    }
}

fn launch_custom(request: &LaunchRequest, client: &CustomClient) -> Result<()> {
    // Validate before acquiring a PAM checkout. Render again with the secret path below.
    let mut context = custom_context(request, request.user.clone());
    prefs::render_args(&client.args, &context)?;
    let checked_out = maybe_checkout_password(request)?;
    if let Some(state) = checked_out.as_ref() {
        context.user = Some(state.username.clone());
    }
    let password = checked_out.as_ref().and_then(|s| s.password.as_ref());
    let secret = if client.args.contains("{password_file}") {
        password
            .map(|s| pam::launch::OneShotSecret::new(s.expose()))
            .transpose()?
    } else {
        if password.is_some() {
            info!(app_id = %request.app_id, "custom client does not accept password injection; enter the password manually");
        }
        None
    };
    context.password_file = secret
        .as_ref()
        .map(|s| s.path().to_string_lossy().into_owned());
    let args = prefs::render_args(&client.args, &context)?;
    let executable = resolve_custom_executable(&client.path)?;
    let mut command = Command::new(&executable);
    command.args(args);
    if let Some(parent) = executable.parent().filter(|p| !p.as_os_str().is_empty()) {
        command.current_dir(parent);
    }
    #[cfg(target_os = "windows")]
    command.creation_flags(0x0000_0010); // CREATE_NEW_CONSOLE, including terminal clients
    let mut child = command
        .spawn()
        .context("launch custom client; check Settings > Clients path and arguments")?;
    let child_id = child.id();
    // Persist before starting the watcher so a fast child cannot clear the entry
    // before it is written. Start the watcher even if persistence fails.
    let cleanup_paths: Vec<String> = secret
        .as_ref()
        .map(|s| vec![s.path().to_string_lossy().into_owned()])
        .unwrap_or_default();
    let recorded = if let Some(state) = checked_out.as_ref() {
        record_pam_launch(
            state.checkout_id,
            &request.app_id,
            &request.app_type,
            child_id,
            &request.target,
            &cleanup_paths,
            Some(&state.base_url),
            Some(&executable.to_string_lossy()),
        )
    } else {
        Ok(())
    };
    let checkout = checked_out
        .as_ref()
        .map(|s| (s.base_url.clone(), s.checkout_id));
    thread::spawn(move || {
        if let Some(secret) = secret {
            secret.wait_until_exit(|| child.try_wait().map(|s| s.is_some()).unwrap_or(true));
        }
        let _ = child.wait();
        if let Some((base_url, checkout_id)) = checkout {
            if !release_pam_launches(&[checkout_id]).is_empty() {
                pam_checkin(base_url, checkout_id, "custom_client_exit");
            }
        }
    });
    recorded
}

/// Clients a launch would find right now, for the Settings summary. Uses the
/// same lookups as the launch functions, not the wider `detect_installed_clients`.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn find_launch_clients() -> crate::ui_model::LaunchClients {
    crate::ui_model::LaunchClients {
        putty: pam::launch::find_putty(),
        openssh: pam::launch::find_openssh(),
        mstsc: find_in_path(&["mstsc.exe"]).or_else(|| {
            let path = system_mstsc_path();
            path.is_file().then(|| path.to_string_lossy().into_owned())
        }),
        vncviewer: find_vnc_viewer(),
    }
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn custom_client_exists(path: &str) -> bool {
    resolve_custom_executable(path).is_ok()
}

fn system_mstsc_path() -> std::path::PathBuf {
    std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"))
        .join("System32/mstsc.exe")
}

fn find_vnc_viewer() -> Option<String> {
    find_in_path(&["vncviewer.exe", "tvnviewer.exe"])
}

fn resolve_custom_executable(path: &str) -> Result<std::path::PathBuf> {
    let candidate = std::path::PathBuf::from(path);
    let executable = if candidate.is_file() {
        Some(std::fs::canonicalize(candidate).context("resolve custom client executable")?)
    } else {
        find_in_path(&[path]).map(std::path::PathBuf::from)
    };
    executable.ok_or_else(|| {
        anyhow!("Custom client executable not found. Check its path in Settings > Clients.")
    })
}

/// Configured executable for the built-in SSH client pam will start.
fn configured_ssh_client_path(request: &SshLaunchRequest) -> Option<String> {
    let id = match pam::launch::resolve_ssh_launch_mode(request) {
        pam::SshLaunchMode::Putty => "putty",
        pam::SshLaunchMode::NativeSsh => "openssh",
        pam::SshLaunchMode::BrowserHtml5 => return None,
    };
    TrayPreferences::load_default()
        .unwrap_or_default()
        .clients
        .builtin_path("ssh", id)
}

/// A configured built-in client path must exist; a typo is reported instead
/// of silently starting a different client.
fn configured_builtin_executable(proto: &str, id: &str, label: &str) -> Result<Option<String>> {
    let Some(path) = TrayPreferences::load_default()
        .unwrap_or_default()
        .clients
        .builtin_path(proto, id)
    else {
        return Ok(None);
    };
    if std::path::Path::new(&path).is_file() {
        return Ok(Some(path));
    }
    Err(anyhow!(
        "{label} not found at `{path}`. Fix the path in Settings > Clients > {}.",
        proto.to_ascii_uppercase()
    ))
}

fn normalized_app_type(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

fn resolve_request_via_local_forward(app_id: &str, request: &LaunchRequest) -> LaunchRequest {
    let Some((host, port)) = wait_for_forwarded_launch_target(app_id, request) else {
        return request.clone();
    };
    let mut resolved = request.clone();
    resolved.target = host;
    resolved.port = Some(port);
    resolved
}

fn launch_ssh(request: &LaunchRequest) -> Result<()> {
    if prefers_browser_terminal(request) {
        return launch_browser_terminal(request);
    }
    info!(app_id = %request.app_id, target = %request.target, launcher = ?request.launcher, credential_id = ?request.credential_id, "starting SSH launch");
    let checked_out = maybe_checkout_password(request)?;
    let effective_user = checked_out
        .as_ref()
        .map(|value| value.username.clone())
        .or_else(|| request.user.clone());
    let mut ssh_request = SshLaunchRequest {
        target: request.target.clone(),
        port: request.port,
        user: effective_user,
        launcher: request.launcher.clone(),
        password: checked_out.as_ref().and_then(|value| {
            value
                .password
                .as_ref()
                .map(|secret| secret.expose().to_string())
        }),
        private_key_pem: checked_out.as_ref().and_then(|value| {
            value
                .private_key_pem
                .as_ref()
                .map(|secret| secret.expose().to_string())
        }),
        passphrase: checked_out.as_ref().and_then(|value| {
            value
                .passphrase
                .as_ref()
                .map(|secret| secret.expose().to_string())
        }),
        client_path: None,
    };
    ssh_request.client_path = configured_ssh_client_path(&ssh_request);
    let outcome = launch_ssh_request(&ssh_request)?;
    info!(app_id = %request.app_id, target = %request.target, launched_child = outcome.child.as_ref().map(|child| child.id()), "SSH launch completed locally");
    if let Some(state) = checked_out {
        if let Some(child) = outcome.child {
            let cleanup_paths: Vec<String> = outcome
                .cleanup_paths
                .iter()
                .map(|path| path.display().to_string())
                .collect();
            record_pam_launch(
                state.checkout_id,
                &request.app_id,
                "ssh",
                child.id(),
                &request.target,
                &cleanup_paths,
                Some(&state.base_url),
                ssh_request.client_path.as_deref(),
            )?;
            spawn_ssh_checkin_watcher(
                state.base_url,
                state.checkout_id,
                child,
                outcome.cleanup_paths,
            );
        }
    }
    Ok(())
}

fn launch_bastion_session(request: &LaunchRequest) -> Result<()> {
    let _ = upsert_launch_request_entry(LaunchRequestEntry::connecting_bastion(
        &request.app_id,
        &request.target,
        request.launcher.as_deref(),
    ));
    let base_url = resolve_server_base_url()
        .ok_or_else(|| anyhow!("resolve server base url for bastion session"))?;
    let agent_id = enrolled_agent_id()?;
    let client = PamHttpClient::new(base_url)?;
    let envelope = block_on_any(client.create_bastion_session(&BastionSessionRequest {
        agent_id,
        app_id: request.app_id.clone(),
    }))?;
    let outcome = match classify_bastion_session(request, &envelope) {
        BastionLaunchKind::GuacBrowser => {
            let session = envelope.session.as_ref().expect("guac kind implies session");
            launch_rdp_guac_browser(request, session, open_external_url)
        }
        BastionLaunchKind::RdpAssistedDirect => {
            let session = envelope.session.as_ref().expect("kind implies session");
            launch_rdp_assisted_direct_bastion(request, session)
        }
        BastionLaunchKind::RdpProxy => {
            let session = envelope.session.as_ref().expect("kind implies session");
            launch_rdp_proxy_session(request, session)
        }
        BastionLaunchKind::SshProxy => {
            let session = envelope.session.as_ref().expect("kind implies session");
            launch_ssh_proxy_session(request, session)
        }
        BastionLaunchKind::RdpUnavailable => Err(anyhow!(
            "RDP bastion broker is not available for this session (check that a PAM credential is linked to the application)"
        )),
        BastionLaunchKind::WebBrowser => {
            let launch_url = resolve_bastion_browser_launch_url(request, &envelope).ok_or_else(
                || anyhow!("bastion session missing browser launch URL or proxy metadata"),
            )?;
            open_external_url(&launch_url)
        }
    };
    if outcome.is_ok() {
        let _ = clear_launch_request_entry(&request.app_id);
    }
    outcome
}

/// Open the SSH client against the server's recording proxy. The password is the
/// one-time session password, never the target account's.
fn launch_ssh_proxy_session(request: &LaunchRequest, session: &BastionSessionRecord) -> Result<()> {
    let preferences = TrayPreferences::load_default().unwrap_or_default();
    let configured_putty = preferences.clients.builtin_path("ssh", "putty");
    let client = ssh_proxy_client(
        &crate::prefs::resolve_launcher(&preferences, "ssh", &request.app_id),
        configured_putty.is_some() || pam::launch::find_putty().is_some(),
    );
    let password = [&session.proxy_password, &session.access_token]
        .into_iter()
        .map(|value| value.trim())
        .find(|value| !value.is_empty())
        .map(str::to_string);
    let outcome = launch_ssh_request(&SshLaunchRequest {
        target: session.proxy_host.trim().to_string(),
        port: Some(session.proxy_port as u16),
        user: Some(session.proxy_username.trim().to_string()),
        launcher: Some(client.to_string()),
        password,
        private_key_pem: None,
        passphrase: None,
        client_path: preferences.clients.builtin_path("ssh", client),
    })?;
    info!(app_id = %request.app_id, session_id = %session.session_id, client, "opened recorded SSH session");
    if let Some(mut child) = outcome.child {
        // ssh reads the password file only when asked for a password, so remove
        // it here in case the connection failed earlier.
        std::thread::spawn(move || {
            let _ = child.wait();
            for path in outcome.cleanup_paths {
                let _ = std::fs::remove_file(path);
            }
        });
    }
    Ok(())
}

/// PuTTY when it is available, as for other SSH launches, and otherwise the
/// OpenSSH client that ships with Windows. Choosing OpenSSH always wins.
fn ssh_proxy_client(choice: &crate::prefs::LauncherChoice, putty_available: bool) -> &'static str {
    use crate::prefs::LauncherChoice;
    match choice {
        LauncherChoice::BuiltIn("openssh") => "openssh",
        _ if putty_available => "putty",
        _ => "openssh",
    }
}

/// How a bastion session response is launched locally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BastionLaunchKind {
    /// `rdp_guac_browser`: open the controller's https launch URL, nothing local.
    GuacBrowser,
    /// RDP straight to the target with checked-out credentials.
    RdpAssistedDirect,
    /// mstsc against the controller's RDP broker (`rdp_proxy`, `*_terminating_broker`).
    RdpProxy,
    /// PuTTY against the SSH bastion.
    SshProxy,
    /// RDP requested but the response carries neither broker nor browser launch.
    RdpUnavailable,
    /// Legacy web bastion: open the launch URL from session/profile/target.
    WebBrowser,
}

fn classify_bastion_session(
    request: &LaunchRequest,
    envelope: &pam::BastionSessionEnvelope,
) -> BastionLaunchKind {
    let is_rdp = normalized_app_type(&request.app_type) == "rdp";
    if let Some(session) = envelope.session.as_ref() {
        let mode = session.proxy_mode.trim().to_ascii_lowercase();
        // The mode decides before any proxy/URL heuristics so a Guacamole
        // response can never degrade into mstsc or a generic browser launch.
        if mode == RDP_GUAC_BROWSER_MODE {
            return BastionLaunchKind::GuacBrowser;
        }
        let has_proxy_fields = bastion_session_has_proxy_fields(session);
        if should_launch_rdp_assisted_direct(request, session) {
            return BastionLaunchKind::RdpAssistedDirect;
        }
        if mode == "rdp_assisted_direct" || has_proxy_fields {
            return if mode == "rdp_proxy" || is_rdp {
                BastionLaunchKind::RdpProxy
            } else {
                BastionLaunchKind::SshProxy
            };
        }
    }
    if is_rdp {
        BastionLaunchKind::RdpUnavailable
    } else {
        BastionLaunchKind::WebBrowser
    }
}

/// Open a Guacamole-rendered RDP session in the default browser and remember
/// it so Disconnect can end it on the controller. `open` is injected so the
/// decision logic is testable without a desktop; production passes
/// `open_external_url`.
fn launch_rdp_guac_browser(
    request: &LaunchRequest,
    session: &BastionSessionRecord,
    open: impl FnOnce(&str) -> Result<()>,
) -> Result<()> {
    let launch_url = rdp_guac_launch_url(session)?;
    let redacted = redact_launch_url(&launch_url);
    info!(
        app_id = %request.app_id,
        session_id = %session.session_id,
        launch_url = %redacted,
        "opening recorded RDP session in browser"
    );
    open(&launch_url).with_context(|| format!("open browser for {redacted}"))?;
    let mut state = BastionLaunchState::load_default().unwrap_or_default();
    state.record(BastionLaunchEntry {
        session_id: session.session_id.trim().to_string(),
        app_id: request.app_id.clone(),
        mode: RDP_GUAC_BROWSER_MODE.to_string(),
        target: request.target.trim().to_string(),
        started_at_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64,
    });
    if let Err(err) = state.save_default() {
        warn!(
            session_id = %session.session_id,
            error = %err,
            "browser session opened but could not be recorded; Disconnect will not end it"
        );
    }
    Ok(())
}

/// The Guacamole launch URL must be https with a host; there is no fallback.
/// Errors never echo the URL (it carries the one-time session token).
fn rdp_guac_launch_url(session: &BastionSessionRecord) -> Result<String> {
    let raw = session.launch_url.trim();
    if raw.is_empty() {
        return Err(anyhow!(
            "recorded RDP session is missing its browser launch URL"
        ));
    }
    let parsed = Url::parse(raw)
        .map_err(|_| anyhow!("recorded RDP session launch URL is not a valid https URL"))?;
    if parsed.scheme() != "https" {
        return Err(anyhow!("recorded RDP session launch URL must use https"));
    }
    if parsed.host_str().map_or(true, str::is_empty) {
        return Err(anyhow!("recorded RDP session launch URL has no host"));
    }
    Ok(raw.to_string())
}

/// Log-safe form of a bastion launch URL: scheme + host[:port], the `/rdp/`
/// prefix when present, and the token segment replaced by `<redacted>`.
/// Query strings are dropped entirely.
fn redact_launch_url(raw: &str) -> String {
    let Ok(parsed) = Url::parse(raw.trim()) else {
        return "<redacted>".to_string();
    };
    let Some(host) = parsed.host_str().filter(|h| !h.is_empty()) else {
        return "<redacted>".to_string();
    };
    let mut out = format!("{}://{host}", parsed.scheme());
    if let Some(port) = parsed.port() {
        out.push(':');
        out.push_str(&port.to_string());
    }
    if parsed.path().starts_with("/rdp/") {
        out.push_str("/rdp/<redacted>/");
    } else {
        out.push_str("/<redacted>");
    }
    out
}

fn bastion_session_has_proxy_fields(session: &BastionSessionRecord) -> bool {
    !session.proxy_host.trim().is_empty()
        && session.proxy_port > 0
        && !session.proxy_username.trim().is_empty()
}

fn should_launch_rdp_assisted_direct(
    request: &LaunchRequest,
    session: &BastionSessionRecord,
) -> bool {
    normalized_app_type(&request.app_type) == "rdp"
        && !bastion_session_has_proxy_fields(session)
        && session.launch_url.trim().is_empty()
}

fn resolve_bastion_browser_launch_url(
    request: &LaunchRequest,
    envelope: &pam::BastionSessionEnvelope,
) -> Option<String> {
    envelope
        .session
        .as_ref()
        .map(|value| value.launch_url.trim().to_string())
        .filter(|value| is_external_browser_url(value))
        .or_else(|| {
            envelope
                .profile
                .as_ref()
                .map(|value| value.web_launch_url.trim().to_string())
                .filter(|value| is_external_browser_url(value))
        })
        .or_else(|| {
            let target = request.target.trim().to_string();
            if is_external_browser_url(&target) {
                Some(target)
            } else {
                None
            }
        })
}

fn is_external_browser_url(value: &str) -> bool {
    let value = value.trim().to_ascii_lowercase();
    value.starts_with("http://") || value.starts_with("https://")
}

/// True when the bookmark launches through the server bastion (no local tunnel).
pub fn bookmark_uses_bastion(bookmark: &BookmarkEntry) -> bool {
    LaunchRequest::parse(&bookmark.launch_uri)
        .map(|request| prefers_bastion_launcher(&request))
        .unwrap_or(false)
}

pub fn prefers_bastion_launcher(request: &LaunchRequest) -> bool {
    matches!(
        request.launcher.as_deref().map(|value| value.trim().to_ascii_lowercase()),
        Some(value) if value == "bastion_web" || value == "bastion-browser" || value == "bastion" || value == "bastion_ssh" || value == "bastion_rdp"
    )
}

fn prefers_browser_terminal(request: &LaunchRequest) -> bool {
    matches!(
        request.launcher.as_deref().map(|value| value.trim().to_ascii_lowercase()),
        Some(value) if value == "browser" || value == "html5" || value == "web"
    )
}

fn launch_browser_terminal(request: &LaunchRequest) -> Result<()> {
    let credential_id = request
        .credential_id
        .ok_or_else(|| anyhow!("browser terminal requires credential_id"))?;
    let base_url = resolve_server_base_url()
        .ok_or_else(|| anyhow!("resolve server base url for browser terminal"))?;
    let agent_id = enrolled_agent_id()?;
    let client = PamHttpClient::new(base_url)?;
    let envelope = block_on_any(client.create_browser_terminal_session(
        &BrowserTerminalSessionRequest {
            agent_id,
            app_id: request.app_id.clone(),
            credential_id,
            user_id: request.user.clone(),
            requested_duration_min: Some(60),
        },
    ))?;
    let url = envelope.url.trim();
    if url.is_empty() {
        return Err(anyhow!("browser terminal missing launch url"));
    }
    open_external_url(url)
}

struct CheckedOutPassword {
    base_url: String,
    checkout_id: i64,
    username: String,
    password: Option<SecretString>,
    private_key_pem: Option<SecretString>,
    passphrase: Option<SecretString>,
}

fn maybe_checkout_password(request: &LaunchRequest) -> Result<Option<CheckedOutPassword>> {
    let Some(credential_id) = request.credential_id else {
        return Ok(None);
    };
    let base_url = resolve_server_base_url()
        .ok_or_else(|| anyhow!("resolve server base url for PAM checkout"))?;
    let agent_id = enrolled_agent_id()?;
    let client = PamHttpClient::new(base_url.clone())?;
    let user_id = request.user.clone();
    let req = CheckoutRequest {
        agent_id,
        app_id: request.app_id.clone(),
        credential_id,
        user_id,
        reason: Some("tray_ssh_launch".to_string()),
        requested_duration_min: Some(60),
        source_ip: None,
        temp_token: request
            .temp_token
            .as_ref()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty()),
    };
    info!(app_id = %request.app_id, target = %request.target, credential_id, launcher = ?request.launcher, temp_token = req.temp_token.is_some(), "requesting PAM checkout");
    let envelope = block_on_any(client.checkout(&req))?;
    info!(app_id = %request.app_id, status = %envelope.status, checkout_id = envelope.checkout.as_ref().map(|value| value.id), reason = ?envelope.reason, mfa_status = ?envelope.mfa_status, "received PAM checkout response");
    if envelope.status.eq_ignore_ascii_case("pending_approval") {
        let target = request.target.clone();
        let checkout_id = envelope.checkout.as_ref().map(|value| value.id);
        let challenge_id = envelope.challenge_id.as_deref();
        let pending_message = match (envelope.reason.as_deref(), envelope.mfa_status.as_deref()) {
            (Some(reason), Some(mfa_status)) if !mfa_status.trim().is_empty() => {
                format!("{reason}; MFA: {mfa_status}")
            }
            (Some(reason), _) => reason.to_string(),
            (_, Some(mfa_status)) if !mfa_status.trim().is_empty() => format!("MFA: {mfa_status}"),
            _ => "pending_approval".to_string(),
        };
        let _ = upsert_launch_request_entry(LaunchRequestEntry::waiting_for_approval(
            &request.app_id,
            checkout_id,
            challenge_id,
            &target,
            request.launcher.as_deref(),
            Some(pending_message.as_str()),
        ));
        return Err(anyhow!("pam checkout pending approval"));
    }
    if envelope.status.eq_ignore_ascii_case("deny") {
        let message = envelope
            .reason
            .unwrap_or_else(|| "access_denied".to_string());
        let _ = upsert_launch_request_entry(LaunchRequestEntry::failed(
            &request.app_id,
            &request.target,
            request.launcher.as_deref(),
            format!("PAM denied: {message}"),
        ));
        return Err(anyhow!("pam checkout denied: {}", message));
    }
    let credential = envelope
        .credential
        .ok_or_else(|| anyhow!("pam checkout missing credential payload"))?;
    let checkout_id = envelope
        .checkout
        .as_ref()
        .map(|value| value.id)
        .ok_or_else(|| anyhow!("pam checkout missing checkout id"))?;
    if credential.password.trim().is_empty() && credential.private_key_pem.trim().is_empty() {
        return Ok(None);
    }
    let _ = clear_launch_request_entry(&request.app_id);
    Ok(Some(CheckedOutPassword {
        base_url,
        checkout_id,
        username: first_non_empty_string(
            &credential.username,
            request.user.as_deref().unwrap_or_default(),
        ),
        password: (!credential.password.trim().is_empty())
            .then(|| SecretString::new(credential.password)),
        private_key_pem: (!credential.private_key_pem.trim().is_empty())
            .then(|| SecretString::new(credential.private_key_pem)),
        passphrase: (!credential.passphrase.trim().is_empty())
            .then(|| SecretString::new(credential.passphrase)),
    }))
}

fn maybe_checkout_rdp_password(request: &LaunchRequest) -> Result<Option<CheckedOutPassword>> {
    maybe_checkout_password(request)
}

fn spawn_ssh_checkin_watcher(
    base_url: String,
    checkout_id: i64,
    mut child: std::process::Child,
    cleanup_paths: Vec<std::path::PathBuf>,
) {
    std::thread::spawn(move || {
        let _ = child.wait();
        for path in cleanup_paths {
            let _ = std::fs::remove_file(path);
        }
        if !release_pam_launches(&[checkout_id]).is_empty() {
            pam_checkin(base_url, checkout_id, "ssh_client_exit");
        }
    });
}

fn resolve_server_base_url() -> Option<String> {
    if let Ok(value) = std::env::var("EGUARD_SERVER_ADDR") {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return Some(agent_api_base_url(trimmed));
        }
    }
    if let Some(value) =
        read_key_value_config_line(r"C:\ProgramData\eGuard\bootstrap.conf", "address")
    {
        return Some(agent_api_base_url(&value));
    }
    // The tray runs as the signed-in user, who cannot read agent.conf.
    let shared = SharedSettings::load();
    if let Some(value) = shared
        .get("ztna", "controller_base_url")
        .or_else(|| shared.get("agent", "server_addr"))
    {
        return Some(agent_api_base_url(value));
    }
    if let Some(value) = read_agent_conf_string("controller_base_url") {
        return Some(agent_api_base_url(&value));
    }
    if let Some(value) = read_agent_conf_string("server_addr") {
        return Some(agent_api_base_url(&value));
    }
    None
}

/// The enrolled id, which is the one the API token was issued for.
fn enrolled_agent_id() -> Result<String> {
    Ok(CredentialStore::shared().load()?.agent_id)
}

fn read_key_value_config_line(path: &str, key: &str) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    for line in raw.lines() {
        let line = line.trim();
        let prefix = format!("{key} = ");
        if let Some(value) = line.strip_prefix(&prefix) {
            let trimmed = value.trim().trim_matches('"').trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn read_agent_conf_string(key: &str) -> Option<String> {
    let raw = std::fs::read_to_string(r"C:\ProgramData\eGuard\agent.conf").ok()?;
    let needle = format!("{key} = ");
    for line in raw.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix(&needle) {
            let trimmed = value.trim().trim_matches('"').trim_matches('\'').trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Terminating brokers (`rdp_terminating_broker`, `rdp_internal_terminating_broker`)
/// authenticate the viewer with the per-session proxy credentials; the target
/// credential stays on the server.
fn bastion_proxy_session_uses_proxy_credentials(session: &BastionSessionRecord) -> bool {
    session
        .proxy_mode
        .trim()
        .to_ascii_lowercase()
        .ends_with("terminating_broker")
}

fn launch_rdp_proxy_session(request: &LaunchRequest, session: &BastionSessionRecord) -> Result<()> {
    if session
        .proxy_mode
        .trim()
        .eq_ignore_ascii_case("rdp_assisted_direct")
    {
        return launch_rdp_assisted_direct_bastion(request, session);
    }
    let proxy_target = session.proxy_host.trim();
    if proxy_target.is_empty()
        || session.proxy_port <= 0
        || session.proxy_username.trim().is_empty()
    {
        return Err(anyhow!(
            "rdp bastion proxy session missing connection metadata"
        ));
    }
    let proxy_request = LaunchRequest {
        app_id: request.app_id.clone(),
        name: request.name.clone(),
        app_type: request.app_type.clone(),
        target: proxy_target.to_string(),
        port: Some(session.proxy_port as u16),
        user: Some(session.proxy_username.trim().to_string()),
        display: request.display.clone(),
        launcher: Some("rdp".to_string()),
        credential_id: None,
        temp_token: None,
    };
    let checked_out = if bastion_proxy_session_uses_proxy_credentials(session) {
        None
    } else {
        maybe_checkout_rdp_password(request)?
    };
    let (rdp_username, rdp_password, checkout_base_url, checkout_id) =
        if let Some(state) = checked_out.as_ref() {
            if let Some(password) = state.password.as_ref() {
                (
                    state.username.clone(),
                    password.expose().to_string(),
                    Some(state.base_url.clone()),
                    Some(state.checkout_id),
                )
            } else {
                (
                    session.proxy_username.trim().to_string(),
                    if !session.proxy_password.trim().is_empty() {
                        session.proxy_password.trim().to_string()
                    } else {
                        session.access_token.trim().to_string()
                    },
                    None,
                    None,
                )
            }
        } else {
            (
                session.proxy_username.trim().to_string(),
                if !session.proxy_password.trim().is_empty() {
                    session.proxy_password.trim().to_string()
                } else {
                    session.access_token.trim().to_string()
                },
                None,
                None,
            )
        };
    if rdp_username.trim().is_empty() || rdp_password.trim().is_empty() {
        return Err(anyhow!(
            "rdp bastion proxy session missing usable credentials"
        ));
    }
    apply_cmdkey_rdp_credential(&proxy_request, &rdp_username, &rdp_password)?;
    let temp_rdp_path = write_temp_rdp_file(&proxy_request, &rdp_username)?;
    let mstsc = configured_builtin_executable("rdp", "mstsc", "Remote Desktop")?
        .or_else(|| find_in_path(&["mstsc.exe"]))
        .unwrap_or_else(|| String::from(r"C:\Windows\System32\mstsc.exe"));
    let mut cmd = Command::new(mstsc);
    cmd.arg(&temp_rdp_path);
    let child = spawn_detached_child(cmd, "rdp-bastion-proxy")?;
    let target_host = proxy_request.target.clone();
    let session_id = session.session_id.clone();
    let base_url = resolve_server_base_url().ok_or_else(|| anyhow!("resolve server base url"))?;
    mark_bastion_session_connected(&base_url, &session_id);
    if let (Some(checkout_base_url), Some(checkout_id)) = (checkout_base_url, checkout_id) {
        spawn_rdp_bastion_checkin_watcher(
            base_url,
            session_id,
            checkout_base_url,
            checkout_id,
            child,
            Some(temp_rdp_path),
            target_host,
        );
        return Ok(());
    }
    thread::spawn(move || {
        let mut child = child;
        let _ = child.wait();
        let _ = std::fs::remove_file(&temp_rdp_path);
        delete_cmdkey_rdp_credential(&target_host);
        close_bastion_session_async(base_url, session_id);
    });
    Ok(())
}

fn launch_rdp_assisted_direct_bastion(
    request: &LaunchRequest,
    session: &BastionSessionRecord,
) -> Result<()> {
    let mstsc = configured_builtin_executable("rdp", "mstsc", "Remote Desktop")?
        .or_else(|| find_in_path(&["mstsc.exe"]))
        .unwrap_or_else(|| String::from(r"C:\Windows\System32\mstsc.exe"));
    let checked_out = maybe_checkout_rdp_password(request)?;
    let mut temp_rdp_path = None;
    if let Some(state) = checked_out.as_ref() {
        if let Some(password) = state.password.as_ref() {
            apply_cmdkey_rdp_credential(request, &state.username, password.expose())?;
            temp_rdp_path = Some(write_temp_rdp_file(request, &state.username)?);
        }
    }
    let mut cmd = Command::new(mstsc);
    if let Some(path) = temp_rdp_path.as_ref() {
        cmd.arg(path);
    } else {
        cmd.arg(format!(
            "/v:{}:{}",
            request.target,
            request.port.unwrap_or(3389)
        ));
        cmd.arg("/f");
    }
    let child = spawn_detached_child(cmd, "rdp-bastion-assisted-direct")?;
    let base_url = resolve_server_base_url().ok_or_else(|| anyhow!("resolve server base url"))?;
    mark_bastion_session_connected(&base_url, &session.session_id);
    let target_host = request.target.clone();
    if let Some(state) = checked_out {
        let session_id = session.session_id.clone();
        spawn_rdp_bastion_checkin_watcher(
            base_url,
            session_id,
            state.base_url,
            state.checkout_id,
            child,
            temp_rdp_path,
            target_host,
        );
        return Ok(());
    }
    let session_id = session.session_id.clone();
    thread::spawn(move || {
        let mut child = child;
        let _ = child.wait();
        if let Some(path) = temp_rdp_path {
            let _ = std::fs::remove_file(path);
        }
        delete_cmdkey_rdp_credential(&target_host);
        close_bastion_session_async(base_url, session_id);
    });
    Ok(())
}

fn launch_rdp(request: &LaunchRequest) -> Result<()> {
    let forced = request.launcher.as_deref() == Some("mstsc");
    let configured = configured_builtin_executable("rdp", "mstsc", "Remote Desktop")?;
    let mstsc = configured
        .clone()
        .or_else(|| find_in_path(&["mstsc.exe"]))
        .or_else(|| {
            let path = system_mstsc_path();
            if !forced || path.is_file() { Some(path.to_string_lossy().into_owned()) } else { None }
        })
        .ok_or_else(|| anyhow!("Remote Desktop (mstsc.exe) is not available. Install it or change Settings > Clients > RDP."))?;

    let checked_out = maybe_checkout_rdp_password(request)?;
    let mut temp_rdp_path = None;
    if let Some(state) = checked_out.as_ref() {
        if let Some(password) = state.password.as_ref() {
            apply_cmdkey_rdp_credential(request, &state.username, password.expose())?;
            temp_rdp_path = Some(write_temp_rdp_file(request, &state.username)?);
        }
    }

    let mut cmd = Command::new(mstsc);
    if let Some(path) = temp_rdp_path.as_ref() {
        cmd.arg(path);
    } else {
        cmd.arg(format!(
            "/v:{}:{}",
            request.target,
            request.port.unwrap_or(3389)
        ));
        if let Some(display) = request.display.as_deref() {
            let parts: Vec<_> = display.split('x').collect();
            if parts.len() == 2 {
                cmd.arg(format!("/w:{}", parts[0]));
                cmd.arg(format!("/h:{}", parts[1]));
            }
        } else {
            cmd.arg("/f");
        }
    }
    let child = spawn_detached_child(cmd, "rdp")?;
    if let Some(state) = checked_out {
        let mut cleanup_paths = Vec::new();
        if let Some(path) = temp_rdp_path.as_ref() {
            cleanup_paths.push(path.display().to_string());
        }
        record_pam_launch(
            state.checkout_id,
            &request.app_id,
            "rdp",
            child.id(),
            &request.target,
            &cleanup_paths,
            Some(&state.base_url),
            configured.as_deref(),
        )?;
        spawn_rdp_checkin_watcher(
            state.base_url,
            state.checkout_id,
            child,
            temp_rdp_path,
            request.target.clone(),
        );
    }
    Ok(())
}

fn launch_vnc(request: &LaunchRequest) -> Result<()> {
    let viewer = configured_builtin_executable("vnc", "vncviewer", "VNC Viewer")?
        .or_else(find_vnc_viewer)
        .ok_or_else(|| {
            anyhow!("No VNC viewer found (`vncviewer.exe`/`tvnviewer.exe`). Install one or set its path in Settings > Clients > VNC.")
        })?;
    let mut cmd = Command::new(viewer);
    cmd.arg(format!(
        "{}:{}",
        request.target,
        request.port.unwrap_or(5900)
    ));
    spawn_detached(cmd, "vnc")
}

fn find_in_path(candidates: &[&str]) -> Option<String> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        for candidate in candidates {
            let full = dir.join(candidate);
            if full.is_file() {
                return Some(full.to_string_lossy().into_owned());
            }
        }
    }
    None
}

fn spawn_detached(mut cmd: Command, label: &str) -> Result<()> {
    cmd.spawn()
        .with_context(|| format!("launch {label} client"))?;
    Ok(())
}

fn spawn_detached_child(mut cmd: Command, label: &str) -> Result<std::process::Child> {
    cmd.spawn()
        .with_context(|| format!("launch {label} client"))
}

fn apply_cmdkey_rdp_credential(
    request: &LaunchRequest,
    username: &str,
    password: &str,
) -> Result<()> {
    let target = format!("TERMSRV/{}", request.target);
    let full_user = first_non_empty_string(username, request.user.as_deref().unwrap_or_default());
    let mut cmd = Command::new("cmdkey");
    cmd.arg(format!("/generic:{target}"))
        .arg(format!("/user:{full_user}"))
        .arg(format!("/pass:{password}"));
    #[cfg(target_os = "windows")]
    configure_hidden_console_command(&mut cmd);
    let status = cmd.status().context("launch cmdkey for rdp credential")?;
    if !status.success() {
        return Err(anyhow!("cmdkey failed for rdp credential injection"));
    }
    Ok(())
}

fn delete_cmdkey_rdp_credential(target_host: &str) {
    let mut cmd = Command::new("cmdkey");
    cmd.arg(format!("/delete:TERMSRV/{target_host}"));
    #[cfg(target_os = "windows")]
    configure_hidden_console_command(&mut cmd);
    let _ = cmd.status();
}

fn write_temp_rdp_file(request: &LaunchRequest, username: &str) -> Result<std::path::PathBuf> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let path = std::env::temp_dir().join(format!("eguard-pam-rdp-{stamp}.rdp"));
    std::fs::write(&path, rdp_file_content(request, username))
        .with_context(|| format!("write temp rdp file {}", path.display()))?;
    Ok(path)
}

fn rdp_file_content(request: &LaunchRequest, username: &str) -> String {
    let mut content = format!(
        "full address:s:{}:{}\nusername:s:{}\nauthentication level:i:0\nprompt for credentials:i:0\nuse multimon:i:0\nsmart sizing:i:1\n",
        request.target,
        request.port.unwrap_or(3389),
        username
    );
    if let Some(display) = request.display.as_deref() {
        let parts: Vec<_> = display.split('x').collect();
        if parts.len() == 2 {
            content.push_str("screen mode id:i:1\n");
            content.push_str(&format!(
                "desktopwidth:i:{}\ndesktopheight:i:{}\n",
                parts[0], parts[1]
            ));
            return content;
        }
    }
    content.push_str("screen mode id:i:2\n");
    content
}

fn spawn_rdp_checkin_watcher(
    base_url: String,
    checkout_id: i64,
    mut child: std::process::Child,
    temp_rdp_path: Option<std::path::PathBuf>,
    target_host: String,
) {
    std::thread::spawn(move || {
        let _ = child.wait();
        if let Some(path) = temp_rdp_path {
            let _ = std::fs::remove_file(path);
        }
        delete_cmdkey_rdp_credential(&target_host);
        if !release_pam_launches(&[checkout_id]).is_empty() {
            pam_checkin(base_url, checkout_id, "rdp_client_exit");
        }
    });
}

fn spawn_rdp_bastion_checkin_watcher(
    server_base_url: String,
    bastion_session_id: String,
    checkout_base_url: String,
    checkout_id: i64,
    mut child: std::process::Child,
    temp_rdp_path: Option<std::path::PathBuf>,
    target_host: String,
) {
    std::thread::spawn(move || {
        let _ = child.wait();
        if let Some(path) = temp_rdp_path {
            let _ = std::fs::remove_file(path);
        }
        delete_cmdkey_rdp_credential(&target_host);
        if !release_pam_launches(&[checkout_id]).is_empty() {
            pam_checkin(checkout_base_url, checkout_id, "rdp_bastion_client_exit");
        }
        close_bastion_session_async(server_base_url, bastion_session_id);
    });
}

fn mark_bastion_session_connected(base_url: &str, session_id: &str) {
    let base_url = base_url.to_string();
    let session_id = session_id.to_string();
    std::thread::spawn(move || {
        let Ok(client) = PamHttpClient::new(base_url) else {
            return;
        };
        if let Ok(runtime) = tokio::runtime::Runtime::new() {
            let _ = runtime.block_on(client.touch_bastion_session_connected(&session_id));
        }
    });
}

fn close_bastion_session_async(base_url: String, session_id: String) {
    std::thread::spawn(move || {
        let Ok(client) = PamHttpClient::new(base_url) else {
            return;
        };
        if let Ok(runtime) = tokio::runtime::Runtime::new() {
            let _ = runtime.block_on(client.close_bastion_session(&session_id));
        }
    });
}

fn first_non_empty_string(primary: &str, fallback: &str) -> String {
    if !primary.trim().is_empty() {
        return primary.trim().to_string();
    }
    fallback.trim().to_string()
}

fn force_cleanup_entry(entry: &PamLaunchEntry, reason: Option<&str>) {
    terminate_launch_process(entry);
    remove_launch_artifacts(entry);
    if let Some(base_url) = entry.base_url.as_deref() {
        if let Ok(client) = PamHttpClient::new(base_url.to_string()) {
            let result = block_on_any(client.checkin(entry.checkout_id, reason));
            if let Err(err) = result {
                warn!(checkout_id = entry.checkout_id, error = %err, "pam cleanup checkin failed");
            }
        }
    }
}

/// Temp secret files and the RDP credential a launch left behind.
fn remove_launch_artifacts(entry: &PamLaunchEntry) {
    for path in &entry.cleanup_paths {
        let _ = std::fs::remove_file(path);
    }
    if entry.launcher_kind.eq_ignore_ascii_case("rdp") {
        delete_cmdkey_rdp_credential(&entry.target_host);
    }
}

/// Kill the recorded client, but only if that PID is still alive and still
/// runs a client this tray launches: PIDs are recycled, and a stale entry
/// (e.g. after reboot) must never take down an unrelated process tree.
fn terminate_launch_process(entry: &PamLaunchEntry) {
    let Some(pid) = entry.process_id else {
        return;
    };
    if !crate::process::process_alive(pid) {
        return;
    }
    let image = crate::process::process_image_path(pid);
    if !may_terminate_image(image.as_deref(), entry.client_exe.as_deref()) {
        warn!(checkout_id = entry.checkout_id, pid, image = ?image, "not terminating PID: it no longer runs the launched client");
        return;
    }
    #[cfg(target_os = "windows")]
    {
        let mut cmd = Command::new("taskkill");
        cmd.args(["/PID", &pid.to_string(), "/T", "/F"]);
        configure_hidden_console_command(&mut cmd);
        let _ = cmd.status();
    }
}

fn record_pam_launch(
    checkout_id: i64,
    app_id: &str,
    launcher_kind: &str,
    process_id: u32,
    target_host: &str,
    cleanup_paths: &[String],
    base_url: Option<&str>,
    client_exe: Option<&str>,
) -> Result<()> {
    let mut state = PamLaunchState::load_default()?;
    state
        .entries
        .retain(|entry| entry.checkout_id != checkout_id);
    state.entries.push(PamLaunchEntry {
        checkout_id,
        app_id: app_id.to_string(),
        launcher_kind: launcher_kind.to_string(),
        process_id: Some(process_id),
        target_host: target_host.to_string(),
        cleanup_paths: cleanup_paths.to_vec(),
        started_at_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64,
        base_url: base_url.map(|value| value.to_string()),
        client_exe: client_exe
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string),
    });
    state.save_default()
}

fn wait_for_web_launch_target(app_id: &str, direct_target: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(45);
    let direct_socket = launch_target_socket_addr(direct_target);
    while Instant::now() < deadline {
        if let Some(target) = active_web_launch_target(app_id, direct_target) {
            return target;
        }
        if let Some(addr) = direct_socket {
            if TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_ok() {
                return direct_target.to_string();
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    direct_target.to_string()
}

fn wait_for_forwarded_launch_target(
    app_id: &str,
    request: &LaunchRequest,
) -> Option<(String, u16)> {
    let deadline = Instant::now() + Duration::from_secs(45);
    let direct_socket = launch_request_socket_addr(request);
    while Instant::now() < deadline {
        if let Some((host, port)) = active_forwarded_launch_target(app_id) {
            return Some((host, port));
        }
        if let Some(addr) = direct_socket {
            if TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_ok() {
                return Some((request.target.clone(), request.port.unwrap_or(addr.port())));
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    None
}

fn active_web_launch_target(app_id: &str, direct_target: &str) -> Option<String> {
    let state = SessionState::load_default().ok()?;
    let session = state
        .sessions
        .iter()
        .find(|session| session.app_id == app_id && session.status == "active")?;
    Some(
        session
            .local_url
            .clone()
            .unwrap_or_else(|| direct_target.to_string()),
    )
}

fn active_forwarded_launch_target(app_id: &str) -> Option<(String, u16)> {
    let state = SessionState::load_default().ok()?;
    let session = state
        .sessions
        .iter()
        .find(|session| session.app_id == app_id && session.status == "active")?;
    forwarded_host_port_from_session(session)
}

fn forwarded_host_port_from_session(session: &crate::state::SessionEntry) -> Option<(String, u16)> {
    let local = session.local_url.as_deref()?.trim();
    let parsed = url::Url::parse(local).ok()?;
    let host = parsed.host_str()?.to_string();
    let port = parsed.port_or_known_default()?;
    Some((host, port))
}

fn launch_request_socket_addr(request: &LaunchRequest) -> Option<SocketAddr> {
    let port = request.port?;
    (request.target.as_str(), port)
        .to_socket_addrs()
        .ok()?
        .find(|addr| addr.is_ipv4())
}

fn launch_target_socket_addr(target: &str) -> Option<SocketAddr> {
    let parsed = url::Url::parse(target).ok()?;
    let host = parsed.host_str()?;
    let port = parsed.port_or_known_default()?;
    (host, port)
        .to_socket_addrs()
        .ok()?
        .find(|addr| addr.is_ipv4())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use pam::{BastionProfileRecord, BastionSessionEnvelope, BastionSessionRecord};

    use super::{
        active_forwarded_launch_target, active_web_launch_target,
        bastion_proxy_session_uses_proxy_credentials, classify_bastion_session,
        launch_rdp_guac_browser, normalized_app_type, rdp_file_content, rdp_guac_launch_url,
        redact_launch_url, resolve_bastion_browser_launch_url, resolve_request_via_local_forward,
        should_launch_rdp_assisted_direct, BastionLaunchKind, BastionLaunchState,
        RDP_GUAC_BROWSER_MODE,
    };

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn preferences_and_connect_with_choose_expected_ssh_client() {
        use crate::prefs::LauncherChoice;
        let mut prefs = crate::state::TrayPreferences::default();
        prefs.clients.ssh.default = "putty".into();
        let mut request = crate::protocol::LaunchRequest::parse(
            "eguard-ztna://launch?app_id=test&app_type=ssh&target=localhost",
        )
        .unwrap();
        // Resolve only; this seam never spawns a process.
        for (override_value, expected) in [
            (None, "putty"),
            (Some("openssh"), "openssh"),
            (Some("html5"), "html5"),
        ] {
            request.launcher = override_value.map(str::to_string);
            let choice = super::resolve_request_launcher(&prefs, &request);
            assert_eq!(choice, LauncherChoice::BuiltIn(expected));
            let ssh = pam::SshLaunchRequest {
                launcher: Some(expected.into()),
                ..Default::default()
            };
            let expected_mode = match expected {
                "putty" => pam::SshLaunchMode::Putty,
                "openssh" => pam::SshLaunchMode::NativeSsh,
                _ => pam::SshLaunchMode::BrowserHtml5,
            };
            assert_eq!(pam::launch::resolve_ssh_launch_mode(&ssh), expected_mode);
        }
        request.launcher = Some("auto".into());
        assert_eq!(
            super::resolve_request_launcher(&prefs, &request),
            LauncherChoice::Auto
        );
    }

    #[test]
    fn recorded_ssh_uses_openssh_without_putty_or_when_chosen() {
        use crate::prefs::LauncherChoice;
        for (choice, putty_available, expected) in [
            (LauncherChoice::Auto, true, "putty"),
            (LauncherChoice::Auto, false, "openssh"),
            (LauncherChoice::BuiltIn("putty"), false, "openssh"),
            (LauncherChoice::BuiltIn("openssh"), true, "openssh"),
        ] {
            assert_eq!(super::ssh_proxy_client(&choice, putty_available), expected);
        }
    }

    #[test]
    fn all_protocols_resolve_custom_and_per_app_overrides() {
        use crate::prefs::{CustomClient, LauncherChoice};
        let client = CustomClient {
            id: "test-client".into(),
            name: "Test client".into(),
            path: "test-client.exe".into(),
            args: "{host}".into(),
        };
        let mut prefs = crate::state::TrayPreferences::default();
        for clients in [
            &mut prefs.clients.ssh,
            &mut prefs.clients.rdp,
            &mut prefs.clients.vnc,
            &mut prefs.clients.web,
        ] {
            clients.default = "custom:test-client".into();
            clients.custom.push(client.clone());
        }
        for proto in ["ssh", "rdp", "vnc", "web"] {
            let request = crate::protocol::LaunchRequest::parse(&format!(
                "eguard-ztna://launch?app_id=test&app_type={proto}&target=localhost"
            ))
            .unwrap();
            assert_eq!(
                super::resolve_request_launcher(&prefs, &request),
                LauncherChoice::Custom(client.clone())
            );
        }
        prefs.per_app.entry("test".into()).or_default().launcher = Some("auto".into());
        let request = crate::protocol::LaunchRequest::parse(
            "eguard-ztna://launch?app_id=test&app_type=ssh&target=localhost",
        )
        .unwrap();
        assert_eq!(
            super::resolve_request_launcher(&prefs, &request),
            LauncherChoice::Auto
        );
    }

    #[test]
    fn credential_precedence() {
        assert_eq!(super::select_credential(Some(3), Some(2), Some(1)), Some(3));
        assert_eq!(super::select_credential(None, Some(2), Some(1)), Some(2));
        assert_eq!(super::select_credential(None, None, Some(1)), Some(1));
        assert_eq!(super::select_credential(None, None, None), None);
    }

    #[test]
    fn custom_password_file_rendering_and_fake_child_cleanup() {
        let secret = pam::launch::OneShotSecret::new("test-only-secret").unwrap();
        let path = secret.path().to_owned();
        let context = crate::prefs::ArgContext {
            host: Some("host name".into()),
            password_file: Some(path.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let args = crate::prefs::render_args(
            "--host={host} --password-file=\"{password_file}\"",
            &context,
        )
        .unwrap();
        assert_eq!(
            args,
            vec![
                "--host=host name".to_string(),
                format!("--password-file={}", path.display())
            ]
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), "test-only-secret");
        secret.wait_until_exit(|| true); // fake exited child
        assert!(!path.exists());
    }

    #[test]
    fn normalizes_app_type() {
        assert_eq!(normalized_app_type(" RDP "), "rdp");
    }

    #[test]
    fn prefers_local_url_when_present() {
        let _guard = crate::test_env::lock();
        let dir = unique_test_dir();
        unsafe {
            std::env::set_var("EGUARD_TRAY_DATA_DIR", &dir);
        }
        fs::write(
            dir.join("ztna-sessions.json"),
            r#"{
  "sessions": [
    {
      "session_id": "s1",
      "app_id": "app-1",
      "status": "active",
      "local_url": "http://127.0.0.1:45678/"
    }
  ]
}"#,
        )
        .expect("write sessions");

        assert_eq!(
            active_web_launch_target("app-1", "http://172.16.10.11:18080/").as_deref(),
            Some("http://127.0.0.1:45678/")
        );

        unsafe {
            std::env::remove_var("EGUARD_TRAY_DATA_DIR");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn falls_back_to_original_url_for_active_direct_route_session() {
        let _guard = crate::test_env::lock();
        let dir = unique_test_dir();
        unsafe {
            std::env::set_var("EGUARD_TRAY_DATA_DIR", &dir);
        }
        fs::write(
            dir.join("ztna-sessions.json"),
            r#"{
  "sessions": [
    {
      "session_id": "s1",
      "app_id": "app-1",
      "status": "active"
    }
  ]
}"#,
        )
        .expect("write sessions");

        assert_eq!(
            active_web_launch_target("app-1", "http://172.16.10.11:18080/").as_deref(),
            Some("http://172.16.10.11:18080/")
        );

        unsafe {
            std::env::remove_var("EGUARD_TRAY_DATA_DIR");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolves_local_forward_target_for_ssh_like_launches() {
        let _guard = crate::test_env::lock();
        let dir = unique_test_dir();
        unsafe {
            std::env::set_var("EGUARD_TRAY_DATA_DIR", &dir);
        }
        fs::write(
            dir.join("ztna-sessions.json"),
            r#"{
  "sessions": [
    {
      "session_id": "s1",
      "app_id": "app-ssh",
      "status": "active",
      "local_url": "http://127.0.0.1:41234/"
    }
  ]
}"#,
        )
        .expect("write sessions");

        let request = crate::protocol::LaunchRequest {
            app_id: "app-ssh".to_string(),
            name: None,
            app_type: "ssh".to_string(),
            target: "172.16.10.11".to_string(),
            port: Some(22),
            user: None,
            display: None,
            launcher: Some("ssh".to_string()),
            credential_id: None,
            temp_token: None,
        };
        let resolved = resolve_request_via_local_forward("app-ssh", &request);
        assert_eq!(resolved.target, "127.0.0.1");
        assert_eq!(resolved.port, Some(41234));
        assert_eq!(
            active_forwarded_launch_target("app-ssh"),
            Some(("127.0.0.1".to_string(), 41234))
        );

        unsafe {
            std::env::remove_var("EGUARD_TRAY_DATA_DIR");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rdp_file_defaults_to_full_screen() {
        let request = crate::protocol::LaunchRequest {
            app_id: "rdp-app".to_string(),
            name: None,
            app_type: "rdp".to_string(),
            target: "10.10.10.10".to_string(),
            port: Some(3390),
            user: None,
            display: None,
            launcher: Some("rdp".to_string()),
            credential_id: None,
            temp_token: None,
        };
        let content = rdp_file_content(&request, "admin");
        assert!(content.contains("full address:s:10.10.10.10:3390\n"));
        assert!(content.contains("username:s:admin\n"));
        assert!(content.contains("screen mode id:i:2\n"));
        assert!(content.contains("smart sizing:i:1\n"));
    }

    #[test]
    fn rdp_file_uses_explicit_display_when_requested() {
        let request = crate::protocol::LaunchRequest {
            app_id: "rdp-app".to_string(),
            name: None,
            app_type: "rdp".to_string(),
            target: "10.10.10.10".to_string(),
            port: Some(3389),
            user: None,
            display: Some("1280x720".to_string()),
            launcher: Some("rdp".to_string()),
            credential_id: None,
            temp_token: None,
        };
        let content = rdp_file_content(&request, "admin");
        assert!(content.contains("screen mode id:i:1\n"));
        assert!(content.contains("desktopwidth:i:1280\n"));
        assert!(content.contains("desktopheight:i:720\n"));
        assert!(!content.contains("screen mode id:i:2\n"));
    }

    #[test]
    fn rdp_terminating_broker_uses_proxy_credentials() {
        let session = BastionSessionRecord {
            session_id: "s-rdp".to_string(),
            app_id: "rdp-app".to_string(),
            agent_id: String::new(),
            profile_id: String::new(),
            status: String::new(),
            launch_url: String::new(),
            access_token: "token".to_string(),
            proxy_host: "broker.internal".to_string(),
            proxy_port: 53390,
            proxy_username: "broker-user".to_string(),
            proxy_password: "broker-pass".to_string(),
            proxy_mode: "rdp_terminating_broker".to_string(),
            proxy_host_key_hint: String::new(),
            expires_at: String::new(),
        };
        assert!(bastion_proxy_session_uses_proxy_credentials(&session));
        let internal = BastionSessionRecord {
            proxy_mode: "rdp_internal_terminating_broker".to_string(),
            ..session.clone()
        };
        assert!(bastion_proxy_session_uses_proxy_credentials(&internal));
        let direct = BastionSessionRecord {
            proxy_mode: "rdp_proxy".to_string(),
            ..session
        };
        assert!(!bastion_proxy_session_uses_proxy_credentials(&direct));
    }

    #[test]
    fn rdp_bastion_without_proxy_metadata_uses_assisted_direct_not_browser_url() {
        let request = crate::protocol::LaunchRequest {
            app_id: "rdp-app".to_string(),
            name: None,
            app_type: "rdp".to_string(),
            target: "10.10.10.10".to_string(),
            port: Some(3389),
            user: None,
            display: None,
            launcher: Some("bastion_rdp".to_string()),
            credential_id: None,
            temp_token: None,
        };
        let session = BastionSessionRecord {
            session_id: "s-rdp".to_string(),
            app_id: "rdp-app".to_string(),
            agent_id: String::new(),
            profile_id: String::new(),
            status: String::new(),
            launch_url: String::new(),
            access_token: String::new(),
            proxy_host: String::new(),
            proxy_port: 0,
            proxy_username: String::new(),
            proxy_password: String::new(),
            proxy_mode: String::new(),
            proxy_host_key_hint: String::new(),
            expires_at: String::new(),
        };
        let envelope = BastionSessionEnvelope {
            status: "created".to_string(),
            session: Some(session.clone()),
            profile: None,
        };

        assert!(should_launch_rdp_assisted_direct(&request, &session));
        assert_eq!(
            resolve_bastion_browser_launch_url(&request, &envelope),
            None
        );
    }

    #[test]
    fn web_bastion_can_still_fall_back_to_http_target() {
        let request = crate::protocol::LaunchRequest {
            app_id: "web-app".to_string(),
            name: None,
            app_type: "web".to_string(),
            target: "https://example.internal/".to_string(),
            port: None,
            user: None,
            display: None,
            launcher: Some("bastion".to_string()),
            credential_id: None,
            temp_token: None,
        };
        let envelope = BastionSessionEnvelope {
            status: "created".to_string(),
            session: None,
            profile: Some(BastionProfileRecord {
                profile_id: String::new(),
                name: String::new(),
                protocol: "web".to_string(),
                bastion_host: String::new(),
                bastion_port: 0,
                jump_username: String::new(),
                web_launch_url: String::new(),
            }),
        };

        assert_eq!(
            resolve_bastion_browser_launch_url(&request, &envelope).as_deref(),
            Some("https://example.internal/")
        );
    }

    fn rdp_bastion_request() -> crate::protocol::LaunchRequest {
        crate::protocol::LaunchRequest {
            app_id: "rdp-app".to_string(),
            name: None,
            app_type: "rdp".to_string(),
            target: "10.10.10.10".to_string(),
            port: Some(3389),
            user: None,
            display: None,
            launcher: Some("bastion_rdp".to_string()),
            credential_id: None,
            temp_token: None,
        }
    }

    const GUAC_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn guac_session() -> BastionSessionRecord {
        BastionSessionRecord {
            session_id: "s-guac".to_string(),
            app_id: "rdp-app".to_string(),
            agent_id: String::new(),
            profile_id: String::new(),
            status: "active".to_string(),
            launch_url: format!("https://bssb.example:1443/rdp/{GUAC_TOKEN}/"),
            access_token: String::new(),
            proxy_host: String::new(),
            proxy_port: 0,
            proxy_username: String::new(),
            proxy_password: String::new(),
            proxy_mode: RDP_GUAC_BROWSER_MODE.to_string(),
            proxy_host_key_hint: String::new(),
            expires_at: "2026-12-15T10:30:00Z".to_string(),
        }
    }

    fn envelope_with(session: BastionSessionRecord) -> BastionSessionEnvelope {
        BastionSessionEnvelope {
            status: "created".to_string(),
            session: Some(session),
            profile: None,
        }
    }

    #[test]
    fn rdp_guac_browser_mode_dispatches_to_browser_not_mstsc() {
        let request = rdp_bastion_request();
        assert_eq!(
            classify_bastion_session(&request, &envelope_with(guac_session())),
            BastionLaunchKind::GuacBrowser
        );
        // Mode wins even when the response carries no https URL: the error
        // surfaces from the browser path, never a fallback to mstsc/direct.
        let mut no_url = guac_session();
        no_url.launch_url.clear();
        assert_eq!(
            classify_bastion_session(&request, &envelope_with(no_url)),
            BastionLaunchKind::GuacBrowser
        );
        // Case-insensitive, like the other proxy modes.
        let upper = BastionSessionRecord {
            proxy_mode: " RDP_GUAC_BROWSER ".to_string(),
            ..guac_session()
        };
        assert_eq!(
            classify_bastion_session(&request, &envelope_with(upper)),
            BastionLaunchKind::GuacBrowser,
        );
    }

    #[test]
    fn internal_terminating_broker_still_dispatches_to_mstsc_proxy() {
        let request = rdp_bastion_request();
        let broker = BastionSessionRecord {
            proxy_host: "broker.internal".to_string(),
            proxy_port: 53390,
            proxy_username: "broker-user".to_string(),
            proxy_password: "broker-pass".to_string(),
            proxy_mode: "rdp_internal_terminating_broker".to_string(),
            launch_url: String::new(),
            ..guac_session()
        };
        assert_eq!(
            classify_bastion_session(&request, &envelope_with(broker)),
            BastionLaunchKind::RdpProxy
        );
        let bare = BastionSessionRecord {
            proxy_mode: String::new(),
            launch_url: String::new(),
            ..guac_session()
        };
        assert_eq!(
            classify_bastion_session(&request, &envelope_with(bare)),
            BastionLaunchKind::RdpAssistedDirect
        );
        let unavailable = BastionSessionRecord {
            proxy_mode: String::new(),
            launch_url: "https://bssb.example/terminal/x/".to_string(),
            ..guac_session()
        };
        assert_eq!(
            classify_bastion_session(&request, &envelope_with(unavailable)),
            BastionLaunchKind::RdpUnavailable
        );
    }

    #[test]
    fn rdp_guac_launch_url_requires_https() {
        assert_eq!(
            rdp_guac_launch_url(&guac_session()).unwrap(),
            format!("https://bssb.example:1443/rdp/{GUAC_TOKEN}/")
        );
        for (bad, needle) in [
            ("", "missing"),
            ("   ", "missing"),
            ("http://bssb.example:1443/rdp/abc/", "https"),
            ("ftp://bssb.example/rdp/abc/", "https"),
            ("not a url", "https"),
            ("https://", "https"),
        ] {
            let session = BastionSessionRecord {
                launch_url: bad.to_string(),
                ..guac_session()
            };
            let err = rdp_guac_launch_url(&session).unwrap_err().to_string();
            assert!(err.contains(needle), "{bad:?} -> {err}");
            assert!(!err.contains("abc"), "error must not echo the URL: {err}");
        }
    }

    #[test]
    fn redact_launch_url_hides_token_and_query() {
        assert_eq!(
            redact_launch_url(&format!(
                "https://bssb.example:1443/rdp/{GUAC_TOKEN}/?width=1&token={GUAC_TOKEN}"
            )),
            "https://bssb.example:1443/rdp/<redacted>/"
        );
        assert_eq!(
            redact_launch_url("https://bssb.example/terminal/abc123/"),
            "https://bssb.example/<redacted>"
        );
        assert_eq!(redact_launch_url("garbage"), "<redacted>");
        assert!(!redact_launch_url(&guac_session().launch_url).contains(GUAC_TOKEN));
    }

    #[test]
    fn rdp_guac_browser_launch_opens_url_and_records_session_without_token() {
        let _guard = crate::test_env::lock();
        let dir = unique_test_dir();
        unsafe {
            std::env::set_var("EGUARD_TRAY_DATA_DIR", &dir);
        }
        let request = rdp_bastion_request();
        let session = guac_session();
        let opened = std::cell::RefCell::new(Vec::<String>::new());

        launch_rdp_guac_browser(&request, &session, |url| {
            opened.borrow_mut().push(url.to_string());
            Ok(())
        })
        .expect("launch");

        assert_eq!(opened.borrow().as_slice(), [session.launch_url.as_str()]);
        let state = BastionLaunchState::load_default().expect("load state");
        assert_eq!(state.entries.len(), 1);
        let entry = &state.entries[0];
        assert_eq!(entry.session_id, "s-guac");
        assert_eq!(entry.app_id, "rdp-app");
        assert_eq!(entry.mode, RDP_GUAC_BROWSER_MODE);
        assert!(entry.started_at_unix > 0);
        let raw = fs::read_to_string(super::bastion_launch_state_path().unwrap()).unwrap();
        assert!(!raw.contains(GUAC_TOKEN), "record must not contain the token");
        assert!(!raw.contains("/rdp/"), "record must not contain the URL");

        // Relaunch of the same session replaces, not duplicates, the record.
        launch_rdp_guac_browser(&request, &session, |_| Ok(())).expect("relaunch");
        assert_eq!(
            BastionLaunchState::load_default().unwrap().entries.len(),
            1
        );

        unsafe {
            std::env::remove_var("EGUARD_TRAY_DATA_DIR");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rdp_guac_browser_launch_rejects_bad_url_without_opening_or_recording() {
        let _guard = crate::test_env::lock();
        let dir = unique_test_dir();
        unsafe {
            std::env::set_var("EGUARD_TRAY_DATA_DIR", &dir);
        }
        let request = rdp_bastion_request();
        for bad in ["", "http://bssb.example:1443/rdp/abc/"] {
            let session = BastionSessionRecord {
                launch_url: bad.to_string(),
                ..guac_session()
            };
            let opened = std::cell::Cell::new(0);
            let err = launch_rdp_guac_browser(&request, &session, |_| {
                opened.set(opened.get() + 1);
                Ok(())
            })
            .unwrap_err();
            assert_eq!(opened.get(), 0, "{bad:?}: browser must not open");
            assert!(!err.to_string().contains("abc"));
        }
        assert!(BastionLaunchState::load_default()
            .unwrap()
            .entries
            .is_empty());

        // Opener failure: error out, nothing recorded.
        let err = launch_rdp_guac_browser(&request, &guac_session(), |_| {
            Err(anyhow::anyhow!("ShellExecuteW=2"))
        })
        .unwrap_err();
        let chain = format!("{err:#}");
        assert!(chain.contains("ShellExecuteW=2"), "{chain}");
        assert!(chain.contains("/rdp/<redacted>/"), "{chain}");
        assert!(!chain.contains(GUAC_TOKEN), "{chain}");
        assert!(BastionLaunchState::load_default()
            .unwrap()
            .entries
            .is_empty());

        unsafe {
            std::env::remove_var("EGUARD_TRAY_DATA_DIR");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    fn with_tray_dir(test: impl FnOnce(&std::path::Path)) {
        let _guard = crate::test_env::lock();
        let dir = std::env::temp_dir().join(format!(
            "eguard-tray-agent-api-{}-{}",
            std::process::id(),
            TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create dir");
        std::env::set_var("EGUARD_TRAY_DATA_DIR", &dir);
        test(&dir);
        std::env::remove_var("EGUARD_TRAY_DATA_DIR");
        std::env::remove_var("EGUARD_SERVER_ADDR");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn server_base_url_targets_the_agent_listener() {
        with_tray_dir(|_| {
            for (configured, expected) in [
                ("http://10.0.0.5:50054", "http://10.0.0.5:50053"),
                ("https://edr.example:50054", "https://edr.example:50053"),
                ("10.0.0.5:50052", "http://10.0.0.5:50053"),
                ("10.0.0.5", "http://10.0.0.5:50053"),
            ] {
                std::env::set_var("EGUARD_SERVER_ADDR", configured);
                assert_eq!(super::resolve_server_base_url().as_deref(), Some(expected));
            }
        });
    }

    #[test]
    fn server_base_url_comes_from_the_settings_the_service_shares() {
        with_tray_dir(|_| {
            std::env::remove_var("EGUARD_SERVER_ADDR");
            let mut shared = agent_api::SharedSettings::default();
            shared.set("agent", "server_addr", "10.0.0.6:50052");
            shared.publish().unwrap();
            assert_eq!(
                super::resolve_server_base_url().as_deref(),
                Some("http://10.0.0.6:50053")
            );
            shared.set("ztna", "controller_base_url", "http://10.0.0.5:50053");
            shared.publish().unwrap();
            assert_eq!(
                super::resolve_server_base_url().as_deref(),
                Some("http://10.0.0.5:50053")
            );
        });
    }

    #[test]
    fn launch_without_token_asks_for_a_new_installer_and_calls_nothing() {
        with_tray_dir(|_| {
            let server = agent_api::test_support::MockServer::start(200, "{}");
            std::env::set_var("EGUARD_SERVER_ADDR", server.url());
            for uri in [
                "eguard-ztna://launch?app_id=a&app_type=ssh&target=10.0.0.9",
                "eguard-ztna://launch?app_id=a&app_type=ssh&target=10.0.0.9&credential_id=4",
            ] {
                let request = crate::protocol::LaunchRequest::parse(uri).expect("parse");
                let err = super::launch_launch_request_with_session_fallback(&request)
                    .expect_err("launch must fail");
                assert!(agent_api::is_agent_auth_error(&err), "{err:#}");
                assert!(err.to_string().contains("admin portal"));
            }
            assert!(server.requests().is_empty());
        });
    }

    #[test]
    fn rejected_token_fails_waiting_requests_instead_of_polling_forever() {
        with_tray_dir(|dir| {
            agent_api::test_support::store_with(dir, "agent-1", "revoked");
            let server = agent_api::test_support::MockServer::start(
                401,
                r#"{"error":"agent_authentication_required"}"#,
            );
            std::env::set_var("EGUARD_SERVER_ADDR", server.url());
            super::upsert_launch_request_entry(
                crate::state::LaunchRequestEntry::waiting_for_approval(
                    "app-1",
                    Some(7),
                    None,
                    "10.0.0.9",
                    None,
                    None,
                ),
            )
            .expect("store waiting request");

            let err = super::reconcile_pending_launch_requests().expect_err("must fail");
            assert!(agent_api::is_agent_auth_error(&err), "{err:#}");
            super::reconcile_pending_launch_requests().expect("nothing left to poll");

            assert_eq!(server.requests().len(), 1);
            let state = crate::state::LaunchRequestState::load_default().expect("state");
            assert!(state.entries[0].status.eq_ignore_ascii_case("launch_failed"));
        });
    }

    fn unique_test_dir() -> PathBuf {
        let base = std::env::temp_dir();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("unix epoch")
            .as_nanos();
        let dir = base.join(format!(
            "eguard-tray-launcher-test-{}-{}",
            nonce,
            TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create test dir");
        dir
    }
}
