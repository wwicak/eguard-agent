#![cfg(target_os = "windows")]

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::Serialize;
use tao::event::{Event, StartCause, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::WindowBuilder;
use tracing::{error, info};
use wry::{WebView, WebViewBuilder};

use crate::app::{set_tray_autostart, uninstall_agent_with_token};
use crate::launcher::{
    cleanup_pam_launch, launch_bookmark, launch_launch_request_with_session_fallback,
};
use crate::protocol::LaunchRequest;
use crate::state::{
    bookmark_cache_path, clear_launch_request_entry, command_queue_path, detect_installed_clients,
    dlp_state_path, launch_request_state_path, pam_launch_state_path, render_args,
    resolve_launcher, session_state_path, tray_heartbeat_path, upsert_launch_request_entry,
    ArgContext, BookmarkEntry, BookmarkState, DetectedClient, DlpState, LaunchRequestEntry,
    LaunchRequestState, LauncherChoice, PamLaunchState, SessionEntry, SessionState, TrayCommand,
    TrayCommandQueue, TrayPreferences,
};
use crate::toast::{launch_outcome_toast, notify_toast};
use crate::ui_model::{
    build_ui_apps, dns_targets, effective_launcher_override, export_folder_name,
    gateway_handshake_ok, normalize_proto, parse_server_endpoint, parse_wg_handshakes,
    remember_app_choice, set_favorite, validate_preferences, BookmarkExtrasFile, UiApp,
    MANUAL_CREDENTIAL_ID,
};

/// Environment variable the tray sets to open the manager on a given tab.
pub const MANAGER_TAB_ENV: &str = "EGUARD_MANAGER_TAB";
const AGENT_CONFIG_PATH: &str = r"C:\ProgramData\eGuard\agent.conf";
const LOG_DIR: &str = r"C:\ProgramData\eGuard\logs";
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Results of user-initiated actions, surfaced on the next state push.
static LAST_ACTION: Mutex<Option<ActionResult>> = Mutex::new(None);
static DETECTED_CLIENTS: Mutex<Option<Vec<DetectedClient>>> = Mutex::new(None);
static CONNECTION_TEST: Mutex<Option<ConnectionTest>> = Mutex::new(None);

pub fn open_management_window() -> Result<()> {
    let event_loop = EventLoopBuilder::<String>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    let window = WindowBuilder::new()
        .with_title("eGuard ZTNA Manager")
        .with_inner_size(tao::dpi::LogicalSize::new(1040.0, 720.0))
        .build(&event_loop)
        .context("create ZTNA manager window")?;

    // WebView2 writes its user-data folder next to the executable by default
    // (C:\Program Files\eGuard), which an unelevated user cannot write to, so the
    // manager window failed with "create ZTNA manager webview". Use a per-user dir.
    let data_dir = dirs::data_local_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("eGuard")
        .join("tray-webview");
    let _ = fs::create_dir_all(&data_dir);
    let mut web_context = wry::WebContext::new(Some(data_dir));
    let initial_tab = std::env::var(MANAGER_TAB_ENV)
        .ok()
        .filter(|tab| {
            matches!(
                tab.as_str(),
                "applications" | "sessions" | "device" | "settings" | "diagnostic" | "logs"
            )
        })
        .unwrap_or_else(|| "applications".to_string());
    let webview = WebViewBuilder::with_web_context(&mut web_context)
        .with_initialization_script(&format!(
            "window.__EGUARD_INITIAL_TAB = {};",
            json_for_script(&initial_tab)
        ))
        .with_html(manager_html())
        .with_ipc_handler(move |request| {
            let _ = proxy.send_event(request.body().clone());
        })
        .build(&window)
        .context("create ZTNA manager webview")?;

    info!("ZTNA manager window opened");
    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::WaitUntil(std::time::Instant::now() + Duration::from_secs(3));
        match event {
            Event::NewEvents(StartCause::Init)
            | Event::NewEvents(StartCause::ResumeTimeReached { .. }) => {
                push_state_to_webview(&webview)
            }
            Event::UserEvent(message) => {
                if let Err(err) = handle_ipc(message) {
                    error!(error = %err, "ZTNA manager IPC failed");
                }
                push_state_to_webview(&webview);
            }
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                *control_flow = ControlFlow::Exit;
            }
            _ => {}
        }
    });
}

fn handle_ipc(message: String) -> Result<()> {
    let request: UiRequest = serde_json::from_str(&message).context("parse UI request")?;
    let kind = request.kind();
    let result = dispatch_ipc(request);
    if let Some(kind) = kind {
        match &result {
            Ok(Some(message)) => set_last_action(kind, true, message.clone()),
            Ok(None) => {}
            Err(err) => set_last_action(kind, false, format!("{err:#}")),
        }
    }
    result.map(|_| ())
}

/// Returns an optional user-facing success message for actions with feedback.
fn dispatch_ipc(request: UiRequest) -> Result<Option<String>> {
    match request {
        UiRequest::GetPreferences => {}
        UiRequest::SavePreferences { preferences } => return save_preferences(*preferences),
        UiRequest::DetectClients => {
            let clients = detect_installed_clients();
            let count = clients.len();
            *lock(&DETECTED_CLIENTS) = Some(clients);
            return Ok(Some(format!("Detected {count} installed client(s).")));
        }
        UiRequest::TestClient { proto, launcher } => return test_client(&proto, &launcher),
        UiRequest::ConnectWith {
            app_id,
            launcher,
            credential_id,
            remember,
        } => return connect_with(&app_id, &launcher, credential_id, remember),
        UiRequest::SetFavorite { app_id, favorite } => {
            let mut preferences = TrayPreferences::load_default().unwrap_or_default();
            set_favorite(&mut preferences, &app_id, favorite);
            preferences.save_default()?;
        }
        UiRequest::TestConnection => {
            start_connection_test();
            return Ok(Some("Connection test started.".to_string()));
        }
        UiRequest::ExportLogs => return export_logs().map(Some),
        other => dispatch_legacy_ipc(other)?,
    }
    Ok(None)
}

fn dispatch_legacy_ipc(request: UiRequest) -> Result<()> {
    match request {
        UiRequest::Refresh => {}
        UiRequest::OpenApp { app_id } => queue_open_app(&app_id)?,
        UiRequest::RetryApp { app_id } => retry_open_app(&app_id)?,
        UiRequest::Disconnect { session_id } => disconnect_session(&session_id)?,
        UiRequest::DisconnectAll => disconnect_all_sessions()?,
        UiRequest::AcknowledgeDlp { detected_at_unix } => acknowledge_dlp(detected_at_unix)?,
        UiRequest::UninstallWithToken { token } => uninstall_agent_with_token(&token)?,
        _ => {}
    }
    Ok(())
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn set_last_action(kind: &str, ok: bool, message: String) {
    *lock(&LAST_ACTION) = Some(ActionResult {
        kind: kind.to_string(),
        ok,
        message,
        at_unix: now_unix(),
    });
}

fn save_preferences(mut preferences: TrayPreferences) -> Result<Option<String>> {
    validate_preferences(&preferences)?;
    let current = TrayPreferences::load_default().unwrap_or_default();
    // The Settings page edits clients/general only; keep runtime-managed lists
    // (favorites, recents, DLP acknowledgement) as they are on disk.
    preferences.favorite_app_ids = current.favorite_app_ids;
    preferences.recent_launches = current.recent_launches;
    preferences.acknowledged_dlp_detection_unix = current.acknowledged_dlp_detection_unix;
    let autostart_changed = preferences.general.autostart != current.general.autostart;
    preferences.save_default()?;
    if autostart_changed {
        set_tray_autostart(preferences.general.autostart)
            .context("preferences saved, but updating Windows startup failed")?;
    }
    Ok(Some("Settings saved.".to_string()))
}

fn test_client(proto: &str, launcher: &str) -> Result<Option<String>> {
    let proto = normalize_proto(proto);
    let mut preferences = TrayPreferences::load_default().unwrap_or_default();
    // Resolve through the shared resolver using a throw-away per-app override so
    // test results match what a real launch would pick.
    let probe_app = "__eguard_test_client__";
    remember_app_choice(&mut preferences, probe_app, launcher, None);
    match resolve_launcher(&preferences, proto, probe_app) {
        LauncherChoice::Auto => Ok(Some(format!(
            "{} uses automatic detection; nothing to launch.",
            proto.to_ascii_uppercase()
        ))),
        LauncherChoice::BuiltIn(id) => {
            let found = detect_installed_clients()
                .into_iter()
                .find(|client| client.proto == proto && client.id == id);
            match (id, found) {
                ("html5", _) | ("system", _) => Ok(Some(format!("Built-in `{id}` is available."))),
                (_, Some(client)) => {
                    spawn_detached(Path::new(&client.path), &[])?;
                    Ok(Some(format!("Launched {} ({}).", client.name, client.path)))
                }
                (_, None) => Err(anyhow::anyhow!(
                    "built-in client `{id}` was not found on this device"
                )),
            }
        }
        LauncherChoice::Custom(client) => {
            let sample = ArgContext {
                host: Some("example.internal".into()),
                port: Some(22),
                user: Some("user".into()),
                url: Some("https://example.internal/".into()),
                app_id: "test".into(),
                session_id: "test".into(),
                password_file: Some("password.txt".into()),
            };
            let preview = render_args(&client.args, &sample)?;
            let path = resolve_executable(&client.path)
                .with_context(|| format!("executable `{}` was not found", client.path))?;
            spawn_detached(&path, &[])?;
            Ok(Some(format!(
                "Launched {}. Sample arguments: {}",
                client.name,
                preview.join(" ")
            )))
        }
    }
}

fn resolve_executable(raw: &str) -> Option<PathBuf> {
    let candidate = PathBuf::from(raw.trim().trim_matches('"'));
    if candidate.is_file() {
        return Some(candidate);
    }
    if candidate.components().count() != 1 {
        return None;
    }
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(&candidate))
            .find(|path| path.is_file())
    })
}

fn spawn_detached(path: &Path, args: &[String]) -> Result<()> {
    std::process::Command::new(path)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .with_context(|| format!("start {}", path.display()))?;
    Ok(())
}

fn connect_with(
    app_id: &str,
    launcher: &str,
    credential_id: Option<i64>,
    remember: bool,
) -> Result<Option<String>> {
    let bookmarks = BookmarkState::load_default()?;
    let bookmark = bookmarks
        .bookmarks
        .into_iter()
        .find(|bookmark| bookmark.app_id == app_id)
        .with_context(|| format!("find bookmark {app_id}"))?;
    let mut request = LaunchRequest::parse(&bookmark.launch_uri)
        .with_context(|| format!("parse launch uri for {app_id}"))?;
    request.launcher = effective_launcher_override(request.launcher.as_deref(), launcher);
    // credential_id: null = bookmark default, 0 = Manual (no PAM credential),
    // >0 = a specific server credential.
    match credential_id {
        Some(MANUAL_CREDENTIAL_ID) => request.credential_id = None,
        Some(id) => request.credential_id = Some(id),
        None => {}
    }
    if remember {
        let mut preferences = TrayPreferences::load_default().unwrap_or_default();
        let remembered = credential_id.filter(|id| *id > 0);
        remember_app_choice(&mut preferences, app_id, launcher, remembered);
        preferences.save_default()?;
    }
    let target = bookmark
        .target_host
        .clone()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| app_id.to_string());
    let _ = upsert_launch_request_entry(LaunchRequestEntry::connecting(
        app_id,
        &target,
        request.launcher.as_deref(),
    ));
    queue_command(TrayCommand::OpenApp {
        app_id: app_id.to_string(),
        forward_host: bookmark.target_host.clone(),
        forward_port: bookmark.target_port.map(|port| port as u16),
    })?;
    let app_name = bookmark.name.clone();
    let app_id_owned = app_id.to_string();
    // Launch waits on tunnel grant / PAM checkout; keep the window responsive.
    std::thread::Builder::new()
        .name(format!("ztna-connect-with-{app_id}"))
        .spawn(move || {
            let result = launch_launch_request_with_session_fallback(&request);
            report_launch_outcome(
                &app_id_owned,
                &target,
                request.launcher.as_deref(),
                &app_name,
                result,
            );
        })
        .context("spawn launch thread")?;
    Ok(Some(format!("Connecting to {}…", bookmark.name)))
}

fn report_launch_outcome(
    app_id: &str,
    target: &str,
    launcher: Option<&str>,
    app_name: &str,
    result: Result<()>,
) {
    match &result {
        Ok(()) => {
            let _ = clear_launch_request_entry(app_id);
            notify_toast(launch_outcome_toast(app_name, Ok(())));
        }
        Err(err) => {
            let message = err.to_string();
            if !message.to_ascii_lowercase().contains("pending approval") {
                let _ = upsert_launch_request_entry(LaunchRequestEntry::failed(
                    app_id,
                    target,
                    launcher,
                    message.clone(),
                ));
                error!(app_id, error = %message, "manager launch failed");
            }
            notify_toast(launch_outcome_toast(app_name, Err(&message)));
        }
    }
}

fn start_connection_test() {
    {
        let mut slot = lock(&CONNECTION_TEST);
        if slot.as_ref().is_some_and(|test| test.running) {
            return;
        }
        *slot = Some(ConnectionTest::running());
    }
    let spawned = std::thread::Builder::new()
        .name("ztna-connection-test".into())
        .spawn(|| {
            let result = run_connection_test();
            *lock(&CONNECTION_TEST) = Some(result);
        });
    if spawned.is_err() {
        *lock(&CONNECTION_TEST) = None;
    }
}

fn run_connection_test() -> ConnectionTest {
    let started = Instant::now();
    let mut details = Vec::new();
    let config_path = Path::new(AGENT_CONFIG_PATH);

    let controller_ok = match read_agent_config_value(config_path, "agent", "server_addr")
        .as_deref()
        .and_then(parse_server_endpoint)
    {
        Some((host, port)) => match tcp_probe(&host, port) {
            Ok(elapsed) => {
                details.push(check_row(
                    "Controller",
                    true,
                    format!("{host}:{port} reachable in {} ms", elapsed.as_millis()),
                ));
                true
            }
            Err(err) => {
                details.push(check_row(
                    "Controller",
                    false,
                    format!("{host}:{port}: {err}"),
                ));
                false
            }
        },
        None => {
            details.push(check_row(
                "Controller",
                false,
                "server_addr is not configured in agent.conf".into(),
            ));
            false
        }
    };

    let gateway_ok = match wireguard_handshakes() {
        Ok(handshakes) if handshakes.is_empty() => {
            details.push(check_row(
                "Gateway",
                false,
                "No WireGuard tunnel is up".into(),
            ));
            Some(false)
        }
        Ok(handshakes) => {
            let ok = gateway_handshake_ok(&handshakes);
            let summary = handshakes
                .iter()
                .map(|(iface, age)| match age {
                    Some(age) => format!("{iface}: handshake {age}s ago"),
                    None => format!("{iface}: no handshake yet"),
                })
                .collect::<Vec<_>>()
                .join("; ");
            details.push(check_row("Gateway", ok, summary));
            Some(ok)
        }
        Err(err) => {
            details.push(check_row(
                "Gateway",
                false,
                format!("Handshake status unavailable: {err}"),
            ));
            None
        }
    };

    let bookmarks = BookmarkState::load_default().unwrap_or_default().bookmarks;
    let hosts = dns_targets(&bookmarks, 8);
    let mut dns_ok = true;
    for host in &hosts {
        match resolve_with_timeout(host, 0) {
            Ok(addrs) => details.push(check_row(
                "DNS",
                true,
                format!(
                    "{host} → {}",
                    addrs
                        .iter()
                        .map(|a| a.ip().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )),
            Err(err) => {
                dns_ok = false;
                details.push(check_row("DNS", false, format!("{host}: {err}")));
            }
        }
    }
    if hosts.is_empty() {
        details.push(check_row(
            "DNS",
            true,
            "No application host names to resolve".into(),
        ));
    }

    ConnectionTest {
        running: false,
        controller_ok: Some(controller_ok),
        gateway_ok,
        dns_ok: Some(dns_ok),
        details,
        finished_at_unix: Some(now_unix()),
        duration_ms: started.elapsed().as_millis() as u64,
    }
}

fn check_row(name: &str, ok: bool, detail: String) -> ConnectionCheck {
    ConnectionCheck {
        name: name.to_string(),
        ok,
        detail,
    }
}

/// DNS resolution on a helper thread so a stuck resolver cannot exceed the budget.
fn resolve_with_timeout(host: &str, port: u16) -> Result<Vec<std::net::SocketAddr>> {
    use std::net::ToSocketAddrs;
    let (tx, rx) = std::sync::mpsc::channel();
    let query = (host.to_string(), port);
    std::thread::spawn(move || {
        let result = query
            .to_socket_addrs()
            .map(|addrs| addrs.collect::<Vec<_>>());
        let _ = tx.send(result);
    });
    match rx.recv_timeout(PROBE_TIMEOUT) {
        Ok(Ok(addrs)) if !addrs.is_empty() => Ok(addrs),
        Ok(Ok(_)) => Err(anyhow::anyhow!("no addresses")),
        Ok(Err(err)) => Err(anyhow::anyhow!("resolve failed: {err}")),
        Err(_) => Err(anyhow::anyhow!("resolve timed out after 3 s")),
    }
}

fn tcp_probe(host: &str, port: u16) -> Result<Duration> {
    let started = Instant::now();
    let addrs = resolve_with_timeout(host, port)?;
    let mut last_err = None;
    for addr in addrs {
        let remaining = PROBE_TIMEOUT.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            break;
        }
        match std::net::TcpStream::connect_timeout(&addr, remaining) {
            Ok(_) => return Ok(started.elapsed()),
            Err(err) => last_err = Some(err),
        }
    }
    Err(match last_err {
        Some(err) => anyhow::anyhow!("TCP connect failed: {err}"),
        None => anyhow::anyhow!("TCP connect timed out after 3 s"),
    })
}

fn wireguard_handshakes() -> Result<Vec<(String, Option<i64>)>> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let wg = Path::new(r"C:\Program Files\WireGuard\wg.exe");
    if !wg.is_file() {
        anyhow::bail!("wg.exe not installed");
    }
    let mut child = std::process::Command::new(wg)
        .args(["show", "all", "latest-handshakes"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context("run wg.exe")?;
    let deadline = Instant::now() + PROBE_TIMEOUT;
    loop {
        if let Some(status) = child.try_wait()? {
            let mut out = String::new();
            if let Some(mut stdout) = child.stdout.take() {
                let _ = stdout.read_to_string(&mut out);
            }
            if !status.success() {
                anyhow::bail!("wg.exe exited with {status} (administrator rights may be required)");
            }
            return Ok(parse_wg_handshakes(&out, now_unix()));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            anyhow::bail!("wg.exe timed out after 3 s");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn export_logs() -> Result<String> {
    let desktop = dirs::desktop_dir()
        .or_else(|| dirs::home_dir().map(|home| home.join("Desktop")))
        .context("locate Desktop folder")?;
    let destination = desktop.join(export_folder_name(now_unix()));
    let copied = copy_dir_best_effort(Path::new(LOG_DIR), &destination)?;
    if copied.0 == 0 {
        anyhow::bail!("no log files could be copied from {LOG_DIR}");
    }
    let skipped = if copied.1 > 0 {
        format!(" ({} file(s) skipped)", copied.1)
    } else {
        String::new()
    };
    Ok(format!(
        "Exported {} file(s) to {}{skipped}",
        copied.0,
        destination.display()
    ))
}

/// Recursive copy; files that cannot be read are skipped. Returns (copied, skipped).
fn copy_dir_best_effort(source: &Path, destination: &Path) -> Result<(usize, usize)> {
    fs::create_dir_all(destination).with_context(|| format!("create {}", destination.display()))?;
    let mut copied = 0;
    let mut skipped = 0;
    for entry in fs::read_dir(source).with_context(|| format!("read {}", source.display()))? {
        let Ok(entry) = entry else {
            skipped += 1;
            continue;
        };
        let path = entry.path();
        let target = destination.join(entry.file_name());
        if path.is_dir() {
            match copy_dir_best_effort(&path, &target) {
                Ok((c, s)) => {
                    copied += c;
                    skipped += s;
                }
                Err(_) => skipped += 1,
            }
        } else if fs::copy(&path, &target).is_ok() {
            copied += 1;
        } else {
            skipped += 1;
        }
    }
    Ok((copied, skipped))
}

fn push_state_to_webview(webview: &WebView) {
    let js = format!(
        "window.__EGUARD_SET_STATE({});",
        json_for_script(&load_ui_state())
    );
    if let Err(err) = webview.evaluate_script(&js) {
        error!(error = %err, "refresh ZTNA manager state failed");
    }
}

fn queue_open_app(app_id: &str) -> Result<()> {
    let bookmarks = BookmarkState::load_default()?;
    let bookmark = bookmarks
        .bookmarks
        .iter()
        .find(|bookmark| bookmark.app_id == app_id)
        .with_context(|| format!("find bookmark {app_id}"))?;
    let target = bookmark
        .target_host
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or(app_id);
    let _ = upsert_launch_request_entry(LaunchRequestEntry::connecting(app_id, target, None));
    queue_command(TrayCommand::OpenApp {
        app_id: app_id.to_string(),
        forward_host: bookmark.target_host.clone(),
        forward_port: bookmark.target_port.map(|port| port as u16),
    })?;
    match launch_bookmark(bookmark) {
        Ok(()) => Ok(()),
        Err(err)
            if err
                .to_string()
                .to_ascii_lowercase()
                .contains("pending approval") =>
        {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn retry_open_app(app_id: &str) -> Result<()> {
    let _ = clear_launch_request_entry(app_id);
    queue_open_app(app_id)
}

fn disconnect_session(session_id: &str) -> Result<()> {
    if let Some(checkout_id) = session_id
        .strip_prefix("pam-")
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|value| *value > 0)
    {
        info!(
            checkout_id,
            "disconnecting PAM application session from manager"
        );
        return cleanup_pam_launch(checkout_id);
    }
    queue_command(TrayCommand::Disconnect {
        session_id: session_id.to_string(),
    })
}

fn acknowledge_dlp(detected_at_unix: i64) -> Result<()> {
    let mut preferences = TrayPreferences::load_default()?;
    preferences.acknowledge_dlp_detection(detected_at_unix);
    preferences.save_default()
}

fn disconnect_all_sessions() -> Result<()> {
    // PAM launches are local processes and are not part of the agent's tunnel
    // session list, so clean them up separately from DisconnectAll.
    for entry in PamLaunchState::load_default().unwrap_or_default().entries {
        if let Err(err) = cleanup_pam_launch(entry.checkout_id) {
            error!(checkout_id = entry.checkout_id, error = %err, "disconnect all PAM cleanup failed");
        }
    }
    queue_command(TrayCommand::DisconnectAll)
}

fn queue_command(command: TrayCommand) -> Result<()> {
    let mut queue = TrayCommandQueue::load_default()?;
    queue.push(command);
    queue.save_default()
}

#[derive(Debug, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum UiRequest {
    Refresh,
    OpenApp {
        app_id: String,
    },
    RetryApp {
        app_id: String,
    },
    Disconnect {
        session_id: String,
    },
    DisconnectAll,
    AcknowledgeDlp {
        detected_at_unix: i64,
    },
    UninstallWithToken {
        token: String,
    },
    GetPreferences,
    SavePreferences {
        preferences: Box<TrayPreferences>,
    },
    DetectClients,
    TestClient {
        proto: String,
        launcher: String,
    },
    ConnectWith {
        app_id: String,
        #[serde(default)]
        launcher: String,
        #[serde(default)]
        credential_id: Option<i64>,
        #[serde(default)]
        remember: bool,
    },
    SetFavorite {
        app_id: String,
        favorite: bool,
    },
    TestConnection,
    ExportLogs,
}

impl UiRequest {
    /// Actions whose outcome is reported back to the page via `last_action`.
    fn kind(&self) -> Option<&'static str> {
        Some(match self {
            UiRequest::SavePreferences { .. } => "save_preferences",
            UiRequest::DetectClients => "detect_clients",
            UiRequest::TestClient { .. } => "test_client",
            UiRequest::ConnectWith { .. } => "connect_with",
            UiRequest::SetFavorite { .. } => "set_favorite",
            UiRequest::TestConnection => "test_connection",
            UiRequest::ExportLogs => "export_logs",
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
struct ActionResult {
    kind: String,
    ok: bool,
    message: String,
    at_unix: i64,
}

#[derive(Debug, Clone, Serialize)]
struct ConnectionCheck {
    name: String,
    ok: bool,
    detail: String,
}

#[derive(Debug, Clone, Serialize)]
struct ConnectionTest {
    running: bool,
    controller_ok: Option<bool>,
    gateway_ok: Option<bool>,
    dns_ok: Option<bool>,
    details: Vec<ConnectionCheck>,
    finished_at_unix: Option<i64>,
    duration_ms: u64,
}

impl ConnectionTest {
    fn running() -> Self {
        Self {
            running: true,
            controller_ok: None,
            gateway_ok: None,
            dns_ok: None,
            details: Vec::new(),
            finished_at_unix: None,
            duration_ms: 0,
        }
    }
}

#[derive(Debug, Serialize)]
struct UiState {
    status: String,
    status_label: String,
    loaded_at_unix: i64,
    degraded: bool,
    errors: Vec<String>,
    diagnostics: Vec<DiagnosticRow>,
    bookmarks: Vec<UiApp>,
    sessions: Vec<SessionEntry>,
    preferences: TrayPreferences,
    detected_clients: Vec<DetectedClient>,
    connection_test: Option<ConnectionTest>,
    last_action: Option<ActionResult>,
    pending_requests: Vec<LaunchRequestEntry>,
    command_queue_depth: usize,
    dlp: DlpState,
    dlp_acknowledged: bool,
    logs: Vec<LogFile>,
    device: DeviceInfo,
}

#[derive(Debug, Serialize)]
struct DiagnosticRow {
    name: String,
    path: String,
    ok: bool,
    age_seconds: Option<u64>,
    detail: String,
}

#[derive(Debug, Serialize)]
struct LogFile {
    name: String,
    path: String,
    ok: bool,
    content: String,
}

#[derive(Debug, Serialize)]
struct DeviceInfo {
    hostname: String,
    signed_in_user: String,
    operating_system: String,
    architecture: String,
    agent_id: String,
    agent_mode: String,
    server_address: String,
    agent_service: String,
    agent_config_path: String,
    agent_binary_path: String,
    agent_binary_modified: String,
    tray_version: String,
    tray_process_id: u32,
    posture_summary: String,
    posture_checks: Vec<DevicePostureCheck>,
    applied_policy: Vec<DevicePolicySetting>,
}

#[derive(Debug, Serialize)]
struct DevicePostureCheck {
    name: String,
    status: String,
    detail: String,
}

#[derive(Debug, Serialize)]
struct DevicePolicySetting {
    name: String,
    value: String,
    source: String,
}

fn load_ui_state() -> UiState {
    let now = now_unix();
    let mut errors = Vec::new();
    let bookmarks = load_or_default::<BookmarkState>("bookmarks", &mut errors).bookmarks;
    let mut sessions = load_or_default::<SessionState>("sessions", &mut errors).sessions;
    add_pam_launch_sessions(&mut sessions, &bookmarks, &mut errors);
    let pending_requests = load_or_default::<LaunchRequestState>("launch requests", &mut errors)
        .active_entries()
        .into_iter()
        .filter(|entry| {
            !sessions
                .iter()
                .any(|session| session.app_id == entry.app_id)
        })
        .filter(|entry| !is_stale_connecting_request(entry, now))
        .cloned()
        .collect::<Vec<_>>();
    let command_queue_depth = load_or_default::<TrayCommandQueue>("command queue", &mut errors)
        .commands
        .len();
    let dlp = load_or_default::<DlpState>("DLP state", &mut errors);
    let preferences = match TrayPreferences::load_default() {
        Ok(preferences) => preferences,
        Err(err) => {
            errors.push(format!("Failed to load preferences: {err}"));
            TrayPreferences::default()
        }
    };
    let dlp_acknowledged = dlp
        .last_detection_unix
        .is_some_and(|detected| preferences.is_dlp_detection_acknowledged(detected));
    let bookmark_extras = load_or_default::<BookmarkExtrasFile>("bookmark extras", &mut Vec::new());
    let diagnostics = build_diagnostics();
    let stale = diagnostics.iter().any(|diag| {
        diag.name == "Sessions" && diag.age_seconds.map(|age| age > 300).unwrap_or(false)
    });
    let tray_heartbeat_stale = diagnostics.iter().any(|diag| {
        diag.name == "Tray heartbeat" && diag.age_seconds.map(|age| age > 20).unwrap_or(true)
    });
    if stale {
        errors.push("Agent ZTNA session state looks stale: sessions have not updated for more than 5 minutes".to_string());
    }
    if tray_heartbeat_stale {
        errors.push("Tray heartbeat looks stale; tray watchdog may restart it soon".to_string());
    }

    let waiting = pending_requests
        .iter()
        .any(|entry| entry.status.eq_ignore_ascii_case("waiting_for_approval"));
    let connecting = pending_requests.iter().any(|entry| {
        entry.status.eq_ignore_ascii_case("connecting")
            || entry.status.eq_ignore_ascii_case("connecting_bastion")
    });
    let (status, status_label) =
        if !errors.is_empty() && bookmarks.is_empty() && sessions.is_empty() {
            ("error", "State load failed")
        } else if !errors.is_empty() || stale {
            ("degraded", "Degraded / stale state")
        } else if waiting {
            ("waiting", "Waiting for approval")
        } else if connecting {
            ("connecting", "Connecting")
        } else if !sessions.is_empty() {
            ("connected", "Connected")
        } else {
            ("not_connected", "Not connected")
        };

    UiState {
        status: status.to_string(),
        status_label: status_label.to_string(),
        loaded_at_unix: now,
        degraded: !errors.is_empty() || stale,
        errors,
        diagnostics,
        bookmarks: build_ui_apps(
            bookmarks,
            &bookmark_extras.bookmarks,
            &preferences,
            |bookmark| {
                LaunchRequest::parse(&bookmark.launch_uri)
                    .ok()
                    .and_then(|request| request.credential_id)
            },
        ),
        sessions,
        preferences,
        detected_clients: lock(&DETECTED_CLIENTS).clone().unwrap_or_default(),
        connection_test: lock(&CONNECTION_TEST).clone(),
        last_action: lock(&LAST_ACTION).clone(),
        pending_requests,
        command_queue_depth,
        dlp,
        dlp_acknowledged,
        logs: load_logs(),
        device: load_device_info(),
    }
}

fn add_pam_launch_sessions(
    sessions: &mut Vec<SessionEntry>,
    bookmarks: &[BookmarkEntry],
    errors: &mut Vec<String>,
) {
    let pam_launches = load_or_default::<PamLaunchState>("PAM launches", errors).entries;
    for entry in pam_launches {
        if sessions
            .iter()
            .any(|session| session.app_id == entry.app_id)
        {
            continue;
        }
        let bookmark = bookmarks
            .iter()
            .find(|bookmark| bookmark.app_id == entry.app_id);
        sessions.push(SessionEntry {
            session_id: format!("pam-{}", entry.checkout_id),
            app_id: entry.app_id.clone(),
            app_name: bookmark
                .map(|bookmark| bookmark.name.clone())
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| entry.app_id.clone()),
            transport: format!("pam-{}", entry.launcher_kind.trim().to_ascii_lowercase()),
            status: "active".to_string(),
            started_at: Some(entry.started_at_unix),
            last_activity_at: Some(entry.started_at_unix),
            last_outcome: Some(match entry.process_id {
                Some(pid) => format!("PAM launch active (PID {pid})"),
                None => "PAM launch active".to_string(),
            }),
            local_url: None,
            bytes_tx: None,
            bytes_rx: None,
            active_connections: Some(1),
            tunnel_latency_ms: None,
        });
    }
}

fn is_stale_connecting_request(entry: &LaunchRequestEntry, now: i64) -> bool {
    let status = entry.status.trim().to_ascii_lowercase();
    if status == "waiting_for_approval" {
        return now.saturating_sub(entry.updated_at_unix) > 30 * 60;
    }
    (status == "connecting" || status == "connecting_bastion")
        && now.saturating_sub(entry.updated_at_unix) > 45
}

fn load_or_default<T>(label: &str, errors: &mut Vec<String>) -> T
where
    T: serde::de::DeserializeOwned + Default,
{
    let path = match label {
        "bookmarks" | "bookmark extras" => bookmark_cache_path(),
        "sessions" => session_state_path(),
        "launch requests" => launch_request_state_path(),
        "PAM launches" => pam_launch_state_path(),
        "command queue" => command_queue_path(),
        "DLP state" => dlp_state_path(),
        _ => unreachable!(),
    };
    match path.and_then(|path| {
        if !path.exists() {
            return Ok(T::default());
        }
        let raw = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        serde_json::from_str(&raw).with_context(|| format!("parse {}", path.display()))
    }) {
        Ok(value) => value,
        Err(err) => {
            errors.push(format!("Failed to load {label}: {err}"));
            T::default()
        }
    }
}

fn build_diagnostics() -> Vec<DiagnosticRow> {
    [
        ("Bookmarks", bookmark_cache_path()),
        ("Sessions", session_state_path()),
        ("Launch requests", launch_request_state_path()),
        ("PAM launches", pam_launch_state_path()),
        ("Command queue", command_queue_path()),
        ("DLP state", dlp_state_path()),
        ("Tray heartbeat", tray_heartbeat_path()),
    ]
    .into_iter()
    .map(|(name, path_result)| match path_result {
        Ok(path) => {
            let metadata = fs::metadata(&path).ok();
            let age_seconds = metadata
                .as_ref()
                .and_then(|metadata| metadata.modified().ok())
                .and_then(|modified| SystemTime::now().duration_since(modified).ok())
                .map(|age| age.as_secs());
            DiagnosticRow {
                name: name.to_string(),
                path: path.display().to_string(),
                ok: path.exists(),
                age_seconds,
                detail: if path.exists() { "present" } else { "missing" }.to_string(),
            }
        }
        Err(err) => DiagnosticRow {
            name: name.to_string(),
            path: String::new(),
            ok: false,
            age_seconds: None,
            detail: err.to_string(),
        },
    })
    .collect()
}

fn load_device_info() -> DeviceInfo {
    let config_path = Path::new(AGENT_CONFIG_PATH);
    let agent_binary = Path::new(r"C:\Program Files\eGuard\eguard-agent.exe");
    let agent_binary_modified = fs::metadata(agent_binary)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
        .map(|value| value.as_secs().to_string())
        .unwrap_or_default();
    let agent_service = windows_service_state("eGuardAgent");
    let heartbeat_age = file_age_seconds(&tray_heartbeat_path().ok());
    let session_age = file_age_seconds(&session_state_path().ok());
    let ztna_enabled = read_agent_config_value(config_path, "ztna", "enabled").unwrap_or_default();
    let mut posture_checks = vec![
        posture_check("Agent service", agent_service == "RUNNING", &agent_service),
        posture_check(
            "Tray responsiveness",
            heartbeat_age.map(|age| age <= 20).unwrap_or(false),
            &heartbeat_age
                .map(|age| format!("Heartbeat {age}s ago"))
                .unwrap_or_else(|| "Heartbeat missing".to_string()),
        ),
        posture_check(
            "Agent configuration",
            config_path.exists(),
            if config_path.exists() {
                "Configuration present"
            } else {
                "Configuration missing"
            },
        ),
        posture_check(
            "ZTNA policy",
            ztna_enabled.eq_ignore_ascii_case("true"),
            if ztna_enabled.eq_ignore_ascii_case("true") {
                "ZTNA enabled"
            } else {
                "ZTNA disabled"
            },
        ),
        posture_check(
            "ZTNA state sync",
            session_age.map(|age| age <= 300).unwrap_or(false),
            &session_age
                .map(|age| format!("Session state updated {age}s ago"))
                .unwrap_or_else(|| "Session state missing".to_string()),
        ),
    ];
    let posture_summary = if posture_checks.iter().all(|check| check.status == "pass") {
        "All local posture checks passed"
    } else {
        "One or more local posture checks require attention"
    }
    .to_string();
    let policy = |name: &str, section: &str, key: &str| DevicePolicySetting {
        name: name.to_string(),
        value: read_agent_config_value(config_path, section, key)
            .unwrap_or_else(|| "Not configured".to_string()),
        source: "Local applied agent.conf".to_string(),
    };
    let applied_policy = vec![
        policy("Agent mode", "agent", "mode"),
        policy("Device ownership", "inventory", "ownership"),
        policy("ZTNA enabled", "ztna", "enabled"),
        policy("ZTNA idle timeout", "ztna", "idle_timeout_secs"),
        policy(
            "Policy refresh interval",
            "control_plane",
            "policy_refresh_interval_secs",
        ),
        policy(
            "Compliance check interval",
            "compliance",
            "check_interval_secs",
        ),
        policy(
            "Compliance auto-remediation",
            "compliance",
            "auto_remediate",
        ),
        policy("Autonomous response", "response", "autonomous_response"),
        policy(
            "Self-protection uninstall prevention",
            "self_protection",
            "prevent_uninstall",
        ),
        policy("Scan files on create", "detection", "scan_on_create"),
        policy("Memory scanning", "detection", "memory_scan_enabled"),
        policy(
            "Kernel integrity checks",
            "detection",
            "kernel_integrity_enabled",
        ),
    ];
    DeviceInfo {
        hostname: std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Unknown".to_string()),
        signed_in_user: std::env::var("USERNAME").unwrap_or_else(|_| "Unknown".to_string()),
        operating_system: windows_version(),
        architecture: std::env::consts::ARCH.to_string(),
        agent_id: read_agent_config_value(config_path, "agent", "id").unwrap_or_default(),
        agent_mode: read_agent_config_value(config_path, "agent", "mode").unwrap_or_default(),
        server_address: read_agent_config_value(config_path, "agent", "server_addr")
            .unwrap_or_default(),
        agent_service,
        agent_config_path: config_path.display().to_string(),
        agent_binary_path: agent_binary.display().to_string(),
        agent_binary_modified,
        tray_version: env!("CARGO_PKG_VERSION").to_string(),
        tray_process_id: std::process::id(),
        posture_summary,
        posture_checks: std::mem::take(&mut posture_checks),
        applied_policy,
    }
}

fn posture_check(name: &str, passed: bool, detail: &str) -> DevicePostureCheck {
    DevicePostureCheck {
        name: name.to_string(),
        status: if passed { "pass" } else { "attention" }.to_string(),
        detail: detail.to_string(),
    }
}

fn file_age_seconds(path: &Option<std::path::PathBuf>) -> Option<u64> {
    path.as_ref()
        .and_then(|path| fs::metadata(path).ok())
        .and_then(|metadata| metadata.modified().ok())
        .and_then(|modified| SystemTime::now().duration_since(modified).ok())
        .map(|age| age.as_secs())
}

fn read_agent_config_value(path: &Path, section: &str, key: &str) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let mut in_section = false;
    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line[1..line.len() - 1].trim().eq_ignore_ascii_case(section);
            continue;
        }
        if !in_section {
            continue;
        }
        let Some((candidate, value)) = line.split_once('=') else {
            continue;
        };
        if candidate.trim().eq_ignore_ascii_case(key) {
            return Some(value.trim().trim_matches(['"', '\'']).to_string());
        }
    }
    None
}

fn windows_version() -> String {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    std::process::Command::new("cmd.exe")
        .args(["/c", "ver"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "Microsoft Windows".to_string())
}

fn windows_service_state(service_name: &str) -> String {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    std::process::Command::new("sc.exe")
        .args(["query", service_name])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|output| {
            output.lines().find_map(|line| {
                let line = line.trim();
                if !line.starts_with("STATE") {
                    return None;
                }
                line.split_whitespace().last().map(str::to_string)
            })
        })
        .unwrap_or_else(|| "Unknown".to_string())
}

fn load_logs() -> Vec<LogFile> {
    [
        (
            "Tray Log",
            std::path::PathBuf::from(r"C:\ProgramData\eGuard\logs\tray.log"),
        ),
        (
            "Agent Log",
            std::path::PathBuf::from(r"C:\ProgramData\eGuard\logs\agent.log"),
        ),
    ]
    .into_iter()
    .map(|(name, path)| match tail_log_file(&path, 96 * 1024, 180) {
        Ok(content) => LogFile {
            name: name.to_string(),
            path: path.display().to_string(),
            ok: true,
            content,
        },
        Err(err) => LogFile {
            name: name.to_string(),
            path: path.display().to_string(),
            ok: false,
            content: format!("Failed to read log tail: {err}"),
        },
    })
    .collect()
}

fn tail_log_file(path: &std::path::Path, max_bytes: u64, max_lines: usize) -> Result<String> {
    let mut file = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let len = file.metadata()?.len();
    let start = len.saturating_sub(max_bytes);
    file.seek(SeekFrom::Start(start))?;
    let mut raw = String::new();
    file.read_to_string(&mut raw)?;
    if start > 0 {
        if let Some((_, rest)) = raw.split_once('\n') {
            raw = rest.to_string();
        }
    }
    let lines = raw.lines().collect::<Vec<_>>();
    let start_line = lines.len().saturating_sub(max_lines);
    Ok(lines[start_line..].join("\n"))
}

fn json_for_script<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "null".to_string())
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn manager_html() -> String {
    r#"<!doctype html>
<html>
<head>
<meta charset="utf-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'self' 'unsafe-inline' data:; script-src 'unsafe-inline';">
<title>eGuard ZTNA Manager</title>
<style>
:root { font-family: Segoe UI, Arial, sans-serif; font-size:12px; color:#172033; background:#f5f7fb; }
html, body { margin:0; height:100%; overflow:hidden; }
body { display:flex; flex-direction:column; min-height:0; }
header { display:none; }
h1 { font-size:14px; margin:0; }
main { padding:10px 12px 18px; flex:1; min-height:0; overflow:hidden; display:flex; flex-direction:column; }
.tabs { display:flex; align-items:center; gap:6px; margin-bottom:10px; }
.tab-spacer { flex:1; }
.tabbtn { border:1px solid #c9d3e2; background:white; padding:6px 10px; border-radius:6px; cursor:pointer; font-size:11px; }
.tabbtn.active { background:#1769e0; border-color:#1769e0; color:white; }
.tab { display:none; }
.tab.active { display:flex; flex-direction:column; flex:1; min-height:0; overflow:hidden; }
.card { background:white; border:1px solid #dfe5ef; border-radius:8px; box-shadow:0 1px 2px rgba(16,33,63,.06); margin-bottom:8px; overflow:hidden; }
.card h2 { font-size:12px; margin:0; padding:7px 10px; border-bottom:1px solid #edf1f7; background:#fbfcff; }
.content { padding:8px 10px; }
.status { display:inline-flex; align-items:center; gap:6px; padding:4px 8px; border-radius:999px; font-weight:600; }
.status.connected { background:#e7f7ee; color:#08713b; }
.status.not_connected { background:#eef2f7; color:#526070; }
.status.waiting,.status.connecting { background:#fff7de; color:#946100; }
.status.degraded,.status.error { background:#fdecec; color:#b42318; }
.dot { width:9px; height:9px; border-radius:50%; background:currentColor; }
table { width:100%; border-collapse:collapse; font-size:12px; }
th,td { text-align:left; padding:6px 6px; border-bottom:1px solid #eef2f7; vertical-align:middle; }
th { color:#526070; font-weight:600; background:#fbfcff; }
tr.app-active { background:#eefaf2; }
tr.app-pending { background:#fff8df; }
tr.app-down { opacity:.62; }
.badge { display:inline-block; border-radius:999px; padding:2px 7px; font-size:11px; font-weight:600; }
.badge.active { background:#d9f3e3; color:#08713b; }
.badge.pending { background:#fff0bd; color:#946100; }
.badge.down { background:#eef2f7; color:#526070; }
.badge.failed { background:#fdecec; color:#b42318; }
button { border:1px solid #b9c6d8; background:#fff; color:#172033; border-radius:6px; padding:5px 9px; cursor:pointer; font-size:12px; }
button:hover { background:#f2f6fb; }
button.primary { background:#1769e0; color:white; border-color:#1769e0; }
button.danger { color:#b42318; border-color:#f2b8b5; }
button:disabled { opacity:.55; cursor:not-allowed; }
.muted { color:#687588; }
.errorbox { background:#fff2f2; color:#9b1c1c; border:1px solid #ffcaca; border-radius:8px; padding:10px 12px; margin-top:10px; }
pre { white-space:pre-wrap; word-break:break-word; background:#0f172a; color:#dbeafe; border-radius:8px; padding:10px; max-height:220px; overflow:auto; font-size:11px; margin:0 0 14px 0; }
.log-title { margin:12px 0 6px; font-weight:700; }
#logbox { padding-bottom:28px; }
#applications .card:last-child { flex:1; min-height:0; display:flex; flex-direction:column; margin-bottom:0; }
.app-manager { display:grid; grid-template-columns:300px 1fr; flex:1; min-height:0; overflow:hidden; }
.app-list { border-right:1px solid #dfe5ef; overflow-y:auto; overflow-x:hidden; background:#f8fafc; min-height:0; max-height:100%; overscroll-behavior:contain; padding-bottom:16px; }
.app-list-item { padding:8px 10px; border-bottom:1px solid #e8eef6; cursor:pointer; }
.app-list-item:hover { background:#eef5ff; }
.app-list-item.selected { background:#dbeafe; box-shadow:inset 4px 0 #1769e0; }
.app-list-item.active { background:#ecfdf3; }
.app-list-item.pending { background:#fff8df; }
.app-list-item.failed { background:#fff1f0; }
.app-list-item.down { opacity:.62; }
.app-detail { padding:12px; overflow:hidden; background:white; }
.detail-title { display:flex; align-items:center; justify-content:space-between; gap:8px; margin-bottom:8px; }
.detail-title h2 { padding:0; border:0; background:transparent; font-size:17px; }
.detail-grid { display:grid; grid-template-columns:130px 1fr; gap:6px 10px; margin-top:10px; }
.detail-key { color:#687588; }
.device-card { overflow:auto; }
.device-grid { display:grid; grid-template-columns:180px minmax(0,1fr); gap:0; }
.device-grid > div { padding:8px 10px; border-bottom:1px solid #eef2f7; }
.device-grid .detail-key { background:#fbfcff; font-weight:600; }
.device-section { padding:10px; border-top:1px solid #e6ebf3; }
.device-section h3 { margin:0 0 8px; font-size:12px; }
.posture-summary { padding:8px 10px; border-radius:6px; margin-bottom:8px; background:#eef2f7; }
.check-pass { color:#08713b; font-weight:700; }
.check-attention { color:#b42318; font-weight:700; }
.uninstall-warning { background:#fff2f2; border:1px solid #ffcaca; border-radius:8px; padding:12px; color:#7f1d1d; }
.uninstall-warning h3 { margin:0 0 7px; font-size:13px; }
@media(max-width: 850px) { .app-manager { grid-template-columns:1fr; grid-template-rows:minmax(120px, min(42vh, 280px)) minmax(120px, 1fr); } .app-list { max-height:none; border-right:0; border-bottom:1px solid #dfe5ef; } }
</style>
</head>
<body>
<header></header>
<main>
  <div class="tabs">
    <button class="tabbtn active" onclick="showTab('applications', this)">Applications</button>
    <button class="tabbtn" onclick="showTab('device', this)">This Device</button>
    <button class="tabbtn" onclick="showTab('diagnostic', this)">Diagnostic</button>
    <button class="tabbtn" onclick="showTab('logs', this)">Logs</button>
    <button class="tabbtn" onclick="showTab('uninstall', this)">Uninstall</button>
    <span class="tab-spacer"></span>
    <button class="tabbtn" onclick="send({type:'refresh'})">Refresh</button>
  </div>

  <section id="applications" class="tab active">
    <section class="card"><h2>Status</h2><div class="content" id="status">Loading ZTNA state...</div></section>
    <section class="card"><h2>Applications</h2><div class="app-manager"><div class="app-list" id="apps">Loading...</div><div class="app-detail" id="appdetail">Select an application...</div></div></section>
  </section>

  <section id="device" class="tab">
    <section class="card device-card"><h2>This Device</h2><div id="deviceinfo">Loading...</div></section>
  </section>

  <section id="diagnostic" class="tab">
    <section class="card"><h2>Diagnostic</h2><div class="content" id="diag">Loading...</div></section>
  </section>

  <section id="logs" class="tab">
    <section class="card"><h2>Logs</h2><div class="content"><label><input id="logAutoRefresh" type="checkbox" checked> Auto refresh</label> <button onclick="copyLogs()">Copy logs</button></div><div class="content" id="logbox">Loading...</div></section>
    <div style="height:24px"></div>
  </section>

  <section id="uninstall" class="tab">
    <section class="card"><h2>Uninstall eGuard Agent</h2><div class="content"><div class="uninstall-warning"><h3>Protected removal</h3><div>Uninstalling removes eGuard protection from this device. Continue only if you are authorized to remove the endpoint agent.</div></div><p>Paste the one-time uninstall token sent by your administrator. It is validated and consumed by eGuard before removal begins.</p><label for="uninstallToken">One-time uninstall token</label><div style="display:flex;gap:8px;margin-top:5px"><input id="uninstallToken" type="password" autocomplete="off" placeholder="Paste token" style="flex:1;min-width:0"><button class="danger" onclick="uninstallWithToken()">Uninstall Agent</button></div><div id="uninstallMessage" class="muted" style="margin-top:8px"></div></div></section>
  </section>
  <div style="height:16px"></div>
</main>
<script>
const optimistic = new Map();
const retryUntil = new Map();
function esc(v){ return String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function send(msg){ if(msg.type==='open_app') optimistic.set(msg.app_id, Date.now()); window.ipc.postMessage(JSON.stringify(msg)); }
function connectApp(id){ send({type:'open_app', app_id:id}); }
function copyLogs(){ const text = Array.from(document.querySelectorAll('#logbox pre')).map(p => p.innerText).join('\n\n'); navigator.clipboard.writeText(text).catch(() => {}); }
function retryApp(id){ const now=Date.now(); const until=retryUntil.get(id)||0; if(now < until) return; optimistic.delete(id); retryUntil.set(id, now + 10000); send({type:'retry_app', app_id:id}); }
function disconnectSession(id){ send({type:'disconnect', session_id:id}); }
function acknowledgeDlp(detectedAt){ send({type:'acknowledge_dlp', detected_at_unix:detectedAt}); }
function uninstallWithToken(){ const token=document.getElementById('uninstallToken').value.trim(); if(!token){ document.getElementById('uninstallMessage').textContent='Enter the one-time token from your administrator.'; return; } if(!confirm('Uninstall eGuard Agent from this device? The token will be consumed and this cannot be undone.')) return; document.getElementById('uninstallMessage').textContent='Requesting Administrator approval…'; send({type:'uninstall_with_token', token}); }
function age(s){ return s == null ? 'n/a' : (s < 60 ? s + 's ago' : Math.round(s/60) + 'm ago'); }
function table(rows, empty){ return rows.length ? '<table>'+rows.join('')+'</table>' : '<div class="muted">'+empty+'</div>'; }
function showTab(id, btn){ document.querySelectorAll('.tab').forEach(x=>x.classList.remove('active')); document.querySelectorAll('.tabbtn').forEach(x=>x.classList.remove('active')); document.getElementById(id).classList.add('active'); btn.classList.add('active'); }
function selectApp(id){ window.__selectedAppId=id; window.__EGUARD_SET_STATE(window.__lastState); }
function statusTextFor(b, sess, pending){
  const opt = optimistic.get(b.app_id);
  if(sess){ optimistic.delete(b.app_id); return ['active','Active']; }
  if(pending){
    const ps = String(pending.status||'').toLowerCase();
    if(ps === 'waiting_for_approval') return ['pending','Pending approval'];
    if(ps === 'connecting' || ps === 'connecting_bastion') return ['pending','Connecting'];
    return ['failed', pending.message || 'Failed'];
  }
  if(opt && Date.now() - opt < 15000){ return ['pending','Queued']; }
  if(opt) optimistic.delete(b.app_id);
  if(String(b.health_status||'').toLowerCase()==='down') return ['down','Down'];
  return ['','Ready'];
}
function renderDetail(b, sess, pending, st){
  const retryLeft = Math.max(0, Math.ceil(((retryUntil.get(b.app_id)||0) - Date.now()) / 1000));
  const action = sess
    ? '<button class="danger" onclick="disconnectSession(this.dataset.session)" data-session="'+esc(sess.session_id)+'">Disconnect</button>'
    : (pending ? '<button '+(retryLeft>0?'disabled ':'')+'onclick="retryApp(this.dataset.appid)" data-appid="'+esc(b.app_id)+'">'+(retryLeft>0?'Retry in '+retryLeft+'s':'Retry')+'</button>' : '<button class="primary" '+(st[0]==='pending'?'disabled ':'')+'onclick="connectApp(this.dataset.appid)" data-appid="'+esc(b.app_id)+'">'+(st[0]==='pending'?'Queued':'Connect')+'</button>');
  return '<div class="detail-title"><h2>'+esc(b.name)+'</h2><span class="badge '+esc(st[0])+'">'+esc(st[1])+'</span></div>'+
    '<div>'+action+'</div><div class="detail-grid">'+
    '<div class="detail-key">Application ID</div><div>'+esc(b.app_id)+'</div>'+
    '<div class="detail-key">Type</div><div>'+esc(b.app_type)+'</div>'+
    '<div class="detail-key">Health</div><div>'+esc(b.health_status)+'</div>'+
    '<div class="detail-key">Target</div><div>'+esc(b.target_host||'')+':'+esc(b.target_port||'')+'</div>'+
    '<div class="detail-key">Description</div><div>'+esc(b.description||'-')+'</div>'+
    (pending?'<div class="detail-key">Last request</div><div><span class="badge '+(st[0]==='failed'?'failed':'pending')+'">'+esc(pending.status)+'</span> · '+esc(pending.message)+'<br><span class="muted">'+(st[0]==='failed'?'The request ended. Retry starts a new request.':'Use Retry if backend approval is stuck.')+'</span></div>':'')+
    (sess?'<div class="detail-key">Session</div><div>'+esc(sess.session_id)+'<br>'+esc(sess.transport)+' · '+esc(sess.status)+'<br>RX '+esc(sess.bytes_rx||0)+' / TX '+esc(sess.bytes_tx||0)+'</div>':'')+
    '</div>';
}
window.__EGUARD_SET_STATE = function(s){
  window.__lastState = s;
  if(!s){ document.getElementById('status').innerHTML='<div class="errorbox">Failed to load state.</div>'; return; }
  document.getElementById('status').innerHTML = '<span class="status '+esc(s.status)+'"><span class="dot"></span>'+esc(s.status_label)+'</span>'+
    '<div class="muted" style="margin-top:8px">Command queue: '+s.command_queue_depth+' · Last refresh: '+new Date(s.loaded_at_unix*1000).toLocaleString()+'</div>'+
    (s.errors && s.errors.length ? '<div class="errorbox">'+s.errors.map(esc).join('<br>')+'</div>' : '');

  const pendingByApp = new Map((s.pending_requests||[]).map(r => [r.app_id, r]));
  const sessionByApp = new Map((s.sessions||[]).map(x => [x.app_id, x]));
  if(!window.__selectedAppId && (s.bookmarks||[]).length) window.__selectedAppId = s.bookmarks[0].app_id;
  const selectedExists = (s.bookmarks||[]).some(b => b.app_id === window.__selectedAppId);
  if(!selectedExists && (s.bookmarks||[]).length) window.__selectedAppId = s.bookmarks[0].app_id;
  document.getElementById('apps').innerHTML = (s.bookmarks||[]).map(b => {
    const pending = pendingByApp.get(b.app_id); const sess = sessionByApp.get(b.app_id); const st = statusTextFor(b, sess, pending);
    const cls = (b.app_id===window.__selectedAppId?' selected':'') + (st[0] ? ' '+st[0] : '');
    return '<div class="app-list-item'+cls+'" data-appid="'+esc(b.app_id)+'" onclick="selectApp(this.dataset.appid)"><b>'+esc(b.name)+'</b><div class="muted">'+esc(b.app_type)+' · '+esc(b.target_host||'')+':'+esc(b.target_port||'')+'</div><div style="margin-top:6px"><span class="badge '+esc(st[0])+'">'+esc(st[1])+'</span></div></div>';
  }).join('') || '<div class="content muted">No applications.</div>';
  const b = (s.bookmarks||[]).find(x => x.app_id === window.__selectedAppId);
  if(!b){ document.getElementById('appdetail').innerHTML = '<div class="muted">No application selected.</div>'; }
  else {
    const pending = pendingByApp.get(b.app_id); const sess = sessionByApp.get(b.app_id); const st = statusTextFor(b, sess, pending);
    document.getElementById('appdetail').innerHTML = renderDetail(b, sess, pending, st);
  }

  const d=s.device||{};
  const deviceRows=[['Computer name',d.hostname],['Signed-in user',d.signed_in_user],['Operating system',d.operating_system],['Architecture',d.architecture],['Agent ID',d.agent_id],['Agent mode',d.agent_mode],['Agent service',d.agent_service],['Management server',d.server_address],['Agent binary',d.agent_binary_path],['Agent binary modified',d.agent_binary_modified ? new Date(Number(d.agent_binary_modified)*1000).toLocaleString() : 'Unknown'],['Agent configuration',d.agent_config_path],['ZTNA Manager version',d.tray_version],['Tray process ID',d.tray_process_id]];
  const postureRows=(d.posture_checks||[]).map(c=>'<tr><td><b>'+esc(c.name)+'</b></td><td class="check-'+esc(c.status)+'">'+(c.status==='pass'?'PASS':'ATTENTION')+'</td><td>'+esc(c.detail)+'</td></tr>');
  const dlp=s.dlp||{};
  const dlpStatus=String(dlp.status||'disabled').toLowerCase();
  const lastDetection=dlp.last_detection_unix ? new Date(Number(dlp.last_detection_unix)*1000).toLocaleString() : 'None';
  const dlpRows=[['Status',dlpStatus],['Scanner enabled',dlp.enabled?'Yes':'No'],['Scanner loaded',dlp.scanner_loaded?'Yes':'No'],['Max file scan size',String(dlp.max_file_scan_size_mb||0)+' MB'],['Last detection',lastDetection],['Last rule',dlp.last_rule_id||'None']];
  const acknowledge = dlp.last_detection_unix && !s.dlp_acknowledged ? '<div class="errorbox"><b>DLP alert detected</b><br><span class="muted">Rule '+esc(dlp.last_rule_id||'unknown')+' · '+esc(lastDetection)+'</span><br><button onclick="acknowledgeDlp('+Number(dlp.last_detection_unix)+')">Acknowledge local alert</button></div>' : '';
  document.getElementById('deviceinfo').innerHTML='<div class="device-grid">'+deviceRows.map(r=>'<div class="detail-key">'+esc(r[0])+'</div><div>'+esc(r[1]||'Unknown')+'</div>').join('')+'</div><div class="device-section"><h3>Data Loss Prevention</h3><div class="posture-summary">Status is local only; document content and evidence stay on the endpoint.</div>'+table(dlpRows.map(r=>'<tr><td><b>'+esc(r[0])+'</b></td><td>'+esc(r[1])+'</td></tr>'),'DLP state unavailable.')+acknowledge+'</div><div class="device-section"><h3>Agent Posture</h3><div class="posture-summary">'+esc(d.posture_summary||'Local posture unavailable')+'</div>'+table(postureRows,'No local posture checks available.')+'<div class="muted" style="margin-top:8px">These are local health checks, not a server compliance attestation.</div></div>';
  document.getElementById('diag').innerHTML = '<h3>Launch Requests</h3>' + table((s.pending_requests||[]).map(r => '<tr class="'+((String(r.status).toLowerCase()==='launch_failed')?'':'app-pending')+'"><td><b>'+esc(r.app_id)+'</b><div class="muted">'+esc(r.target)+'</div></td><td>'+esc(r.status)+'</td><td>'+esc(r.message)+'</td></tr>'), 'No launch requests.') + '<h3>State Files</h3>' + table((s.diagnostics||[]).map(d => '<tr><td><b>'+esc(d.name)+'</b><div class="muted">'+esc(d.path)+'</div></td><td>'+ (d.ok ? 'OK' : 'Missing/Error') +'</td><td>'+age(d.age_seconds)+'</td><td>'+esc(d.detail)+'</td></tr>'), 'No diagnostics.');
  const oldLogScroll = Array.from(document.querySelectorAll('#logbox pre')).map(p => p.scrollTop);
  document.getElementById('logbox').innerHTML = (s.logs||[]).map((l,i) => '<div class="log-title">'+esc(l.name)+' <span class="muted">'+esc(l.path)+'</span></div><pre data-logidx="'+i+'">'+esc(l.content)+'</pre>').join('');
  Array.from(document.querySelectorAll('#logbox pre')).forEach((p,i) => { if(oldLogScroll[i] != null) p.scrollTop = oldLogScroll[i]; });
}
window.__EGUARD_SET_STATE(null);
setInterval(() => { const auto = document.getElementById('logAutoRefresh'); if(!auto || auto.checked || document.getElementById('logs').classList.contains('active') === false) send({type:'refresh'}); }, 3000);
setInterval(() => { if(window.__lastState) window.__EGUARD_SET_STATE(window.__lastState); }, 1000);
send({type:'refresh'});
</script>
</body>
</html>"#
        .to_string()
}

#[cfg(test)]
mod tests {
    #[test]
    fn manager_html_contains_local_dlp_alert_and_acknowledge_action() {
        let html = super::manager_html();
        assert!(html.contains("DLP alert detected"));
        assert!(html.contains("Acknowledge local alert"));
        assert!(html
            .contains("Status is local only; document content and evidence stay on the endpoint."));
    }
}
