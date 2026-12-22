#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
// Without the Windows tray/manager modules most UI helpers have no caller.
#![cfg_attr(not(target_os = "windows"), allow(dead_code, unused_imports, unused_variables))]

mod app;
mod launcher;
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
mod manager_html;
mod protocol;
mod state;
mod prefs;
mod process;
mod session_lifecycle;
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
mod toast;
#[cfg(target_os = "windows")]
mod tray;
/// The tray icon / event loop depends on Windows-only crates (`tao`, `tray-icon`).
/// On other hosts only the CLI and the pure launch logic (and its tests) build.
#[cfg(not(target_os = "windows"))]
mod tray {
    pub fn run_windows_tray() -> anyhow::Result<()> {
        Err(anyhow::anyhow!("the tray icon is only available on Windows"))
    }

    pub fn claim_tray_instance() -> bool {
        true
    }
}
#[cfg(target_os = "windows")]
mod ui;
mod uninstall;
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
mod ui_model;

use std::fs::OpenOptions;
use std::path::PathBuf;
use std::sync::Once;
use std::time::Duration;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use tracing::{error, info};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

use app::open_admin_ui;
use launcher::{
    cleanup_all_pam_launches, cleanup_pam_launch, disconnect_session, launch_bookmark,
    launch_launch_request_with_session_fallback, reconcile_pam_launches_on_startup,
    record_launch_failure,
};
use protocol::LaunchRequest;
use state::{
    bookmark_cache_path, command_queue_path, launch_request_state_path, pam_launch_state_path,
    session_state_path, snapshot_bookmark_cache, snapshot_session_cache, tray_heartbeat_path,
    tray_shutdown_marker_path, upsert_launch_request_entry, wait_for_bookmark_cache_update,
    wait_for_session_cache_update, BookmarkState, LaunchRequestEntry, SessionState,
    TrayCommandQueue,
};

#[derive(Parser, Debug)]
#[command(
    name = "Eguard ZTNA",
    about = "Eguard ZTNA tray helper",
    args_conflicts_with_subcommands = true
)]
struct Cli {
    /// Open the manager on the Uninstall tab (Apps & features entry point).
    /// Runs even when a tray instance is already active; exits on close.
    #[arg(long)]
    uninstall: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    RegisterProtocol,
    HandleUrl { url: String },
    List,
    Open { app_id: String },
    ListSessions,
    Disconnect { session_id: String },
    DisconnectAll,
    DisableTransport,
    EnableTransport,
    Refresh,
    OpenAdminUi,
    Manage,
    Paths,
    CleanupPamLaunch { checkout_id: i64 },
    CleanupAllPamLaunches,
    Tray,
    Watchdog { parent_pid: u32 },
    /// Internal: SSH_ASKPASS helper for PAM password launches.
    #[command(hide = true)]
    Askpass,
}

impl Command {
    /// Modes that run a window or tray rather than print to a console.
    fn is_gui(&self) -> bool {
        matches!(
            self,
            Command::Tray | Command::Manage | Command::HandleUrl { .. } | Command::Open { .. }
        )
    }
}

/// A `windows_subsystem = "windows"` process started without a console can
/// still inherit invalid or redirected std handles. Children launched from it
/// (OpenSSH in its own console) then inherit those instead of their new
/// console, leaving the terminal blank or hung. Clear them so children bind to
/// their own console. A real console (CLI use) is left untouched.
#[cfg(target_os = "windows")]
fn detach_std_handles_for_gui() {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Console::{
        GetConsoleWindow, SetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };

    if !unsafe { GetConsoleWindow() }.is_invalid() {
        return;
    }
    for std_handle in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        let _ = unsafe { SetStdHandle(std_handle, HANDLE(std::ptr::null_mut())) };
    }
}

#[cfg(not(target_os = "windows"))]
fn detach_std_handles_for_gui() {}

#[tokio::main]
async fn main() {
    if let Err(err) = real_main().await {
        error!(error = %err, "eguard-tray failed");
        eprintln!("eguard-tray: {err}");
        std::process::exit(1);
    }
}

async fn real_main() -> Result<()> {
    // SSH_ASKPASS helper: ssh invokes `<SSH_ASKPASS> "<prompt>"` (no subcommand), so
    // detect the mode via the env var the launcher sets. Must not touch logs/UI;
    // it only prints the one-shot secret.
    if std::env::var_os("EGUARD_ASKPASS_FILE").is_some()
        || std::env::args().nth(1).as_deref() == Some("askpass")
    {
        return pam::run_askpass();
    }
    init_logging();
    #[cfg(target_os = "windows")]
    let _ = ensure_start_menu_shortcut();
    let cli = Cli::parse();
    if cli.uninstall {
        detach_std_handles_for_gui();
        return open_uninstall_ui();
    }
    let command = cli.command.unwrap_or(Command::Tray);
    if command.is_gui() {
        detach_std_handles_for_gui();
    }

    match command {
        Command::RegisterProtocol => protocol::register_protocol_handler(current_exe_string()?),
        Command::HandleUrl { url } => {
            ensure_background_tray()?;
            let request = LaunchRequest::parse(&url)?;
            // Bastion apps are reached through the server broker, not a local tunnel.
            if !launcher::prefers_bastion_launcher(&request) {
                enqueue_command(state::TrayCommand::OpenApp {
                    app_id: request.app_id.clone(),
                    forward_host: Some(request.forward_host()),
                    forward_port: request.forward_port(),
                })?;
            }
            let result = launch_launch_request_with_session_fallback(&request);
            if let Err(err) = &result {
                record_launch_failure(
                    &request.app_id,
                    &request.target,
                    request.launcher.as_deref(),
                    err,
                );
                // Started from the browser: there is no other window to show this.
                if agent_api::is_agent_auth_error(err) {
                    toast::notify_toast_and_wait(toast::launch_outcome_toast(
                        &request.app_id,
                        Err(&err.to_string()),
                    ));
                }
            }
            result
        }
        Command::List => list_bookmarks(),
        Command::Open { app_id } => open_bookmark(&app_id),
        Command::ListSessions => list_sessions(),
        Command::Disconnect { session_id } => disconnect_session(&session_id),
        Command::DisconnectAll => enqueue_command(state::TrayCommand::DisconnectAll),
        Command::DisableTransport => enqueue_command(state::TrayCommand::DisableTransport),
        Command::EnableTransport => enqueue_command(state::TrayCommand::EnableTransport),
        Command::Refresh => refresh_state(),
        Command::OpenAdminUi => open_admin_ui(),
        Command::Manage => open_management_ui(),
        Command::Paths => print_paths(),
        Command::CleanupPamLaunch { checkout_id } => cleanup_pam_launch(checkout_id),
        Command::CleanupAllPamLaunches => cleanup_all_pam_launches(),
        Command::Tray => {
            // Clear a marker left by an earlier intentional shutdown before the
            // watchdog starts. Otherwise the new watchdog can race this process,
            // observe the old marker, and exit immediately.
            if !tray::claim_tray_instance() {
                info!("tray already running in this session; exiting duplicate instance");
                return Ok(());
            }
            let _ = std::fs::remove_file(tray_shutdown_marker_path()?);
            start_tray_watchdog_if_needed()?;
            reconcile_pam_launches_on_startup()?;
            tray::run_windows_tray()
        }
        Command::Watchdog { parent_pid } => run_tray_watchdog(parent_pid),
        Command::Askpass => pam::run_askpass(),
    }
}

static TRACING_INIT: Once = Once::new();

fn init_logging() {
    TRACING_INIT.call_once(|| {
        let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
            .or_else(|_| tracing_subscriber::EnvFilter::try_new("info"))
            .expect("default tracing filter should be valid");

        if let Some(log_path) = configured_log_path() {
            if let Some(parent) = log_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }

            match OpenOptions::new().create(true).append(true).open(&log_path) {
                Ok(file) => {
                    let writer = std::sync::Mutex::new(file);
                    tracing_subscriber::fmt()
                        .with_env_filter(env_filter)
                        .with_ansi(false)
                        .with_target(false)
                        .with_writer(writer)
                        .init();
                    return;
                }
                Err(_) => {
                    // Fall back to stderr if the log file can't be opened.
                }
            }
        }

        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_ansi(false)
            .with_target(false)
            .init();
    });
}

fn configured_log_path() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("EGUARD_TRAY_LOG_PATH") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }

    #[cfg(target_os = "windows")]
    {
        return Some(PathBuf::from(r"C:\ProgramData\eGuard\logs\tray.log"));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        return Some(PathBuf::from("/var/log/eguard-tray.log"));
    }

    #[allow(unreachable_code)]
    None
}

#[cfg(target_os = "windows")]
fn ensure_start_menu_shortcut() -> Result<()> {
    use std::path::PathBuf;
    use std::process::Command;

    let exe = std::env::current_exe().context("resolve current tray executable path")?;
    // Per-user Start Menu: the tray runs unelevated, and the all-users folder
    // under ProgramData is not writable for standard users.
    let programs_dir = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .map(|p| p.join(r"Microsoft\Windows\Start Menu\Programs"))
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs"));
    // MSI installs own an all-users shortcut that uninstall removes. Drop the
    // per-user copy older trays created (it outlived uninstall) and stop here.
    let all_users = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join(r"Microsoft\Windows\Start Menu\Programs\Eguard ZTNA.lnk");
    if all_users.exists() {
        let _ = std::fs::remove_file(programs_dir.join("Eguard ZTNA.lnk"));
        return Ok(());
    }
    if programs_dir.join("Eguard ZTNA.lnk").exists() {
        return Ok(());
    }
    std::fs::create_dir_all(&programs_dir)
        .with_context(|| format!("create start menu directory {}", programs_dir.display()))?;
    let shortcut_path = programs_dir.join("Eguard ZTNA.lnk");

    let ps_script = format!(
        "$WshShell = New-Object -ComObject WScript.Shell; \
         $Shortcut = $WshShell.CreateShortcut('{shortcut}'); \
         $Shortcut.TargetPath = '{target}'; \
         $Shortcut.Arguments = 'tray'; \
         $Shortcut.WorkingDirectory = '{workdir}'; \
         $Shortcut.IconLocation = '{target},0'; \
         $Shortcut.Description = 'Eguard ZTNA'; \
         $Shortcut.Save()",
        shortcut = shortcut_path.display().to_string().replace('\\', "\\\\"),
        target = exe.display().to_string().replace('\\', "\\\\"),
        workdir = exe
            .parent()
            .unwrap_or_else(|| std::path::Path::new(r"C:\Program Files\eGuard"))
            .display()
            .to_string()
            .replace('\\', "\\\\"),
    );

    Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &ps_script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .context("create start menu shortcut")?;

    Ok(())
}

fn list_bookmarks() -> Result<()> {
    let state = BookmarkState::load_default()?;
    for bookmark in state.bookmarks {
        println!(
            "{}\t{}\t{}\t{}\t{}",
            bookmark.app_id,
            bookmark.name,
            bookmark.app_type,
            bookmark.health_status,
            if bookmark.launcher_supported {
                "supported"
            } else {
                "missing-launcher"
            }
        );
    }
    Ok(())
}

fn open_bookmark(app_id: &str) -> Result<()> {
    let state = BookmarkState::load_default()?;
    let bookmark = state
        .bookmarks
        .iter()
        .find(|bookmark| bookmark.app_id == app_id)
        .cloned()
        .ok_or_else(|| anyhow!("bookmark `{app_id}` not found"))?;
    let parsed = protocol::LaunchRequest::parse(&bookmark.launch_uri)
        .with_context(|| format!("parse launch uri for {}", bookmark.app_id))?;
    upsert_launch_request_entry(LaunchRequestEntry::connecting(
        app_id,
        &parsed.target,
        parsed.launcher.as_deref(),
    ))?;
    let session_snapshot = snapshot_session_cache()?;
    enqueue_command(state::TrayCommand::OpenApp {
        app_id: app_id.to_string(),
        forward_host: bookmark.target_host.clone(),
        forward_port: bookmark.target_port.map(|port| port as u16),
    })?;
    let _ = wait_for_session_cache_update(&session_snapshot, Duration::from_secs(8));
    let result = launch_bookmark(&bookmark);
    if let Err(err) = &result {
        record_launch_failure(app_id, &parsed.target, parsed.launcher.as_deref(), err);
        if session_lifecycle::is_pending_approval_error(&err.to_string()) {
            return Ok(());
        }
    }
    result
}

fn list_sessions() -> Result<()> {
    let state = SessionState::load_default()?;
    for session in state.sessions {
        println!(
            "{}\t{}\t{}\t{}\t{}",
            session.session_id,
            session.app_id,
            session.transport,
            session.status,
            session.last_outcome.unwrap_or_default()
        );
    }
    Ok(())
}

fn enqueue_command(command: state::TrayCommand) -> Result<()> {
    let mut queue = TrayCommandQueue::load_default()?;
    queue.push(command);
    queue.save_default()?;
    info!(path = %command_queue_path()?.display(), "queued tray command");
    Ok(())
}

fn refresh_state() -> Result<()> {
    let bookmark_snapshot = snapshot_bookmark_cache()?;
    enqueue_command(state::TrayCommand::Refresh)?;
    wait_for_bookmark_cache_update(&bookmark_snapshot, Duration::from_secs(15))?;
    let bookmarks = BookmarkState::load_default()?;
    let sessions = SessionState::load_default()?;
    println!(
        "bookmarks={} sessions={} bookmark_cache={} session_state={}",
        bookmarks.bookmarks.len(),
        sessions.sessions.len(),
        bookmark_cache_path()?.display(),
        session_state_path()?.display()
    );
    Ok(())
}

fn open_management_ui() -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        return ui::open_management_window();
    }
    #[cfg(not(target_os = "windows"))]
    {
        open_admin_ui()
    }
}

fn open_uninstall_ui() -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        return ui::open_management_window_on(Some("uninstall".to_string()));
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err(anyhow!("uninstall is only available on Windows"))
    }
}

fn print_paths() -> Result<()> {
    println!("bookmark_cache={}", bookmark_cache_path()?.display());
    println!("session_state={}", session_state_path()?.display());
    println!("command_queue={}", command_queue_path()?.display());
    println!("pam_launch_state={}", pam_launch_state_path()?.display());
    println!(
        "launch_request_state={}",
        launch_request_state_path()?.display()
    );
    Ok(())
}

fn current_exe_string() -> Result<String> {
    let exe = std::env::current_exe().context("resolve current tray executable path")?;
    Ok(exe.to_string_lossy().into_owned())
}

#[cfg(target_os = "windows")]
fn start_tray_watchdog_if_needed() -> Result<()> {
    if std::env::var("EGUARD_TRAY_WATCHDOG_CHILD").ok().as_deref() == Some("1") {
        return Ok(());
    }
    if std::env::var("EGUARD_TRAY_DISABLE_WATCHDOG")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .is_some()
    {
        return Ok(());
    }

    let exe = std::env::current_exe().context("resolve current tray executable path")?;
    std::process::Command::new(exe)
        .args(["watchdog", &std::process::id().to_string()])
        .env("EGUARD_TRAY_WATCHDOG_CHILD", "1")
        .creation_flags(CREATE_NO_WINDOW | 0x0000_0008)
        .spawn()
        .context("start tray watchdog process")?;
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn start_tray_watchdog_if_needed() -> Result<()> {
    Ok(())
}

#[cfg(target_os = "windows")]
fn run_tray_watchdog(parent_pid: u32) -> Result<()> {
    use std::time::{Duration, Instant, SystemTime};

    let heartbeat_path = tray_heartbeat_path()?;
    let shutdown_marker = tray_shutdown_marker_path()?;
    let stale_after = Duration::from_secs(
        std::env::var("EGUARD_TRAY_WATCHDOG_STALE_SECS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| *value >= 10)
            .unwrap_or(20),
    );
    let startup_grace = Duration::from_secs(30);
    let started_at = Instant::now();

    loop {
        std::thread::sleep(Duration::from_secs(5));
        if shutdown_marker.exists() {
            info!(parent_pid, "tray watchdog exiting after intentional shutdown");
            return Ok(());
        }

        let parent_alive = process::process_alive(parent_pid);
        let heartbeat_matches_parent = std::fs::read_to_string(&heartbeat_path)
            .ok()
            .map(|value| value.trim() == parent_pid.to_string())
            .unwrap_or(false);
        let heartbeat_age = std::fs::metadata(&heartbeat_path)
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|modified| SystemTime::now().duration_since(modified).ok());
        let heartbeat_stale = heartbeat_age
            .map(|age| age > stale_after)
            .unwrap_or(true);
        let unresponsive = started_at.elapsed() > startup_grace
            && (!heartbeat_matches_parent || heartbeat_stale);

        if parent_alive && !unresponsive {
            continue;
        }

        if parent_alive {
            info!(parent_pid, ?heartbeat_age, heartbeat_matches_parent, "watchdog restarting unresponsive tray");
            let _ = windows_kill_process(parent_pid);
            std::thread::sleep(Duration::from_secs(1));
        } else {
            info!(parent_pid, "watchdog restarting exited tray");
        }

        let exe = std::env::current_exe().context("resolve current tray executable path")?;
        std::process::Command::new(exe)
            .arg("tray")
            // The watchdog itself carries this marker. Do not propagate it to
            // the replacement tray, which must create its own watchdog.
            .env_remove("EGUARD_TRAY_WATCHDOG_CHILD")
            .creation_flags(CREATE_NO_WINDOW | 0x0000_0008)
            .spawn()
            .context("restart unhealthy tray process")?;
        return Ok(());
    }
}

#[cfg(not(target_os = "windows"))]
fn run_tray_watchdog(_parent_pid: u32) -> Result<()> {
    Ok(())
}

#[cfg(target_os = "windows")]
fn windows_kill_process(pid: u32) -> Result<()> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    let handle = unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) }
        .context("open stale tray process for termination")?;
    unsafe { TerminateProcess(handle, 1) }.context("terminate stale tray process")?;
    let _ = unsafe { CloseHandle(handle) };
    Ok(())
}

fn ensure_background_tray() -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        if tray::is_tray_running() {
            return Ok(());
        }

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;

        let exe = std::env::current_exe().context("resolve current tray executable path")?;
        std::process::Command::new(exe)
            .arg("tray")
            .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
            .spawn()
            .context("start tray background process")?;
    }

    Ok(())
}

/// Tests that change process environment variables must hold this lock.
#[cfg(test)]
mod test_env {
    use std::sync::{Mutex, MutexGuard};

    static LOCK: Mutex<()> = Mutex::new(());

    pub fn lock() -> MutexGuard<'static, ()> {
        LOCK.lock().unwrap_or_else(|err| err.into_inner())
    }
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    #[test]
    fn uninstall_flag_parses_without_subcommand() {
        let cli = Cli::try_parse_from(["eguard-tray.exe", "--uninstall"]).unwrap();
        assert!(cli.uninstall);
        assert!(cli.command.is_none());
    }

    #[test]
    fn uninstall_flag_conflicts_with_subcommands() {
        assert!(Cli::try_parse_from(["eguard-tray.exe", "--uninstall", "tray"]).is_err());
        let cli = Cli::try_parse_from(["eguard-tray.exe", "tray"]).unwrap();
        assert!(!cli.uninstall);
    }
}
