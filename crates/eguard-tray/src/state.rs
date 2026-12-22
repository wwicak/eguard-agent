use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};

pub use crate::prefs::{
    detect_installed_clients, render_args, resolve_launcher, AppPreferences, ArgContext,
    ClientPreferences, CustomClient, DetectedClient, GeneralPreferences, LauncherChoice,
    PerAppPreferences, ProtocolClients,
};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BookmarkState {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub bookmarks: Vec<BookmarkEntry>,
}

#[derive(Debug, Clone, Default)]
pub struct BookmarkCacheSnapshot {
    pub version: String,
    pub modified_at_unix_millis: Option<u128>,
}

#[derive(Debug, Clone, Default)]
pub struct SessionCacheSnapshot {
    pub session_count: usize,
    pub modified_at_unix_millis: Option<u128>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BookmarkEntry {
    pub app_id: String,
    pub name: String,
    #[serde(default)]
    pub icon: Option<String>,
    pub app_type: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default = "default_health")]
    pub health_status: String,
    pub launch_uri: String,
    #[serde(default)]
    pub launcher_supported: bool,
    #[serde(default)]
    pub target_host: Option<String>,
    #[serde(default)]
    pub target_port: Option<u32>,
    #[serde(default)]
    pub display_hint: Option<String>,
    #[serde(default)]
    pub user_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub credentials: Vec<BookmarkCredential>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_decision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct BookmarkCredential {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub credential_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DlpState {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub scanner_loaded: bool,
    #[serde(default)]
    pub max_file_scan_size_mb: u32,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub last_detection_unix: Option<i64>,
    #[serde(default)]
    pub last_rule_id: Option<String>,
}

impl DlpState {
    pub fn load_default() -> Result<Self> {
        let mut state: Self = read_json_or_default(dlp_state_path()?)?;
        state.status = normalized_dlp_status(&state.status, state.enabled, state.scanner_loaded);
        Ok(state)
    }
}

pub fn normalized_dlp_status(raw: &str, enabled: bool, scanner_loaded: bool) -> String {
    if !enabled {
        return "disabled".to_string();
    }
    match raw.trim().to_ascii_lowercase().as_str() {
        "active" if scanner_loaded => "active".to_string(),
        "disabled" | "active" | "degraded" => "degraded".to_string(),
        _ => "degraded".to_string(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SessionState {
    #[serde(default)]
    pub sessions: Vec<SessionEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LaunchRequestState {
    #[serde(default)]
    pub entries: Vec<LaunchRequestEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaunchRequestEntry {
    pub app_id: String,
    #[serde(default)]
    pub checkout_id: Option<i64>,
    #[serde(default)]
    pub challenge_id: Option<String>,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub launcher: Option<String>,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub created_at_unix: i64,
    #[serde(default)]
    pub updated_at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PamLaunchState {
    #[serde(default)]
    pub entries: Vec<PamLaunchEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TrayPreferences {
    pub version: u32,
    pub clients: ClientPreferences,
    pub per_app: PerAppPreferences,
    pub general: GeneralPreferences,
    #[serde(default)]
    pub favorite_app_ids: Vec<String>,
    #[serde(default)]
    pub recent_launches: Vec<RecentLaunchEntry>,
    #[serde(default)]
    pub acknowledged_dlp_detection_unix: Option<i64>,
}

impl Default for TrayPreferences {
    fn default() -> Self {
        Self {
            version: crate::prefs::preferences_version(),
            clients: ClientPreferences::default(),
            per_app: PerAppPreferences::default(),
            general: GeneralPreferences::default(),
            favorite_app_ids: Vec::new(),
            recent_launches: Vec::new(),
            acknowledged_dlp_detection_unix: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecentLaunchEntry {
    pub app_id: String,
    #[serde(default)]
    pub app_name: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub launcher: Option<String>,
    #[serde(default)]
    pub app_type: String,
    #[serde(default)]
    pub pam: bool,
    #[serde(default)]
    pub launched_at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PamLaunchEntry {
    pub checkout_id: i64,
    pub app_id: String,
    pub launcher_kind: String,
    #[serde(default)]
    pub process_id: Option<u32>,
    #[serde(default)]
    pub target_host: String,
    #[serde(default)]
    pub cleanup_paths: Vec<String>,
    #[serde(default)]
    pub started_at_unix: i64,
    #[serde(default)]
    pub base_url: Option<String>,
    /// Executable actually launched, when it is not a well-known client
    /// (custom client or configured path). Used to verify the PID before kill.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_exe: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionEntry {
    pub session_id: String,
    pub app_id: String,
    #[serde(default)]
    pub app_name: String,
    #[serde(default)]
    pub transport: String,
    #[serde(default = "default_status")]
    pub status: String,
    #[serde(default)]
    pub started_at: Option<i64>,
    #[serde(default)]
    pub last_activity_at: Option<i64>,
    #[serde(default)]
    pub last_outcome: Option<String>,
    #[serde(default)]
    pub local_url: Option<String>,
    #[serde(default)]
    pub bytes_tx: Option<i64>,
    #[serde(default)]
    pub bytes_rx: Option<i64>,
    #[serde(default)]
    pub active_connections: Option<i32>,
    #[serde(default)]
    pub tunnel_latency_ms: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TrayCommandQueue {
    #[serde(default)]
    pub commands: Vec<QueuedTrayCommand>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedTrayCommand {
    pub id: String,
    pub created_at_unix: i64,
    pub command: TrayCommand,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TrayCommand {
    Disconnect {
        session_id: String,
    },
    DisconnectAll,
    DisableTransport,
    EnableTransport,
    Refresh,
    OpenApp {
        app_id: String,
        forward_host: Option<String>,
        forward_port: Option<u16>,
    },
    CleanupPamLaunch {
        checkout_id: i64,
    },
    CleanupAllPamLaunches,
    /// Tear down every agent session/tunnel of one application.
    CloseApp {
        app_id: String,
    },
}

impl BookmarkState {
    pub fn load_default() -> Result<Self> {
        read_json_or_default(bookmark_cache_path()?)
    }
}

pub fn snapshot_bookmark_cache() -> Result<BookmarkCacheSnapshot> {
    let path = bookmark_cache_path()?;
    let state = BookmarkState::load_default()?;
    let modified_at_unix_millis = file_modified_at_unix_millis(&path)?;
    Ok(BookmarkCacheSnapshot {
        version: state.version,
        modified_at_unix_millis,
    })
}

pub fn wait_for_bookmark_cache_update(
    previous: &BookmarkCacheSnapshot,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let current = snapshot_bookmark_cache()?;
        if current.version != previous.version
            || current.modified_at_unix_millis != previous.modified_at_unix_millis
        {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(250));
    }
    Ok(())
}

impl SessionState {
    pub fn load_default() -> Result<Self> {
        read_json_or_default(session_state_path()?)
    }
}

impl LaunchRequestState {
    pub fn load_default() -> Result<Self> {
        read_json_or_default(launch_request_state_path()?)
    }

    pub fn save_default(&self) -> Result<()> {
        write_json(launch_request_state_path()?, self)
    }

    pub fn active_entries(&self) -> Vec<&LaunchRequestEntry> {
        self.entries
            .iter()
            .filter(|entry| !entry.status.eq_ignore_ascii_case("connected"))
            .collect()
    }
}

impl LaunchRequestEntry {
    pub fn connecting(app_id: &str, target: &str, launcher: Option<&str>) -> Self {
        let now = now_unix();
        Self {
            app_id: app_id.trim().to_string(),
            checkout_id: None,
            challenge_id: None,
            target: target.trim().to_string(),
            launcher: launcher
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
            status: "connecting".to_string(),
            message: "Connecting".to_string(),
            created_at_unix: now,
            updated_at_unix: now,
        }
    }

    pub fn connecting_bastion(app_id: &str, target: &str, launcher: Option<&str>) -> Self {
        let now = now_unix();
        Self {
            app_id: app_id.trim().to_string(),
            checkout_id: None,
            challenge_id: None,
            target: target.trim().to_string(),
            launcher: launcher
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
            status: "connecting_bastion".to_string(),
            message: "Creating bastion session".to_string(),
            created_at_unix: now,
            updated_at_unix: now,
        }
    }

    pub fn waiting_for_approval(
        app_id: &str,
        checkout_id: Option<i64>,
        challenge_id: Option<&str>,
        target: &str,
        launcher: Option<&str>,
        reason: Option<&str>,
    ) -> Self {
        let now = now_unix();
        Self {
            app_id: app_id.trim().to_string(),
            checkout_id: checkout_id.filter(|value| *value > 0),
            challenge_id: challenge_id
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string),
            target: target.trim().to_string(),
            launcher: launcher
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
            status: "waiting_for_approval".to_string(),
            message: first_non_empty(reason.unwrap_or_default().trim(), "Waiting for approval")
                .to_string(),
            created_at_unix: now,
            updated_at_unix: now,
        }
    }

    pub fn failed(app_id: &str, target: &str, launcher: Option<&str>, message: String) -> Self {
        let now = now_unix();
        Self {
            app_id: app_id.trim().to_string(),
            checkout_id: None,
            challenge_id: None,
            target: target.trim().to_string(),
            launcher: launcher
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
            status: "launch_failed".to_string(),
            message,
            created_at_unix: now,
            updated_at_unix: now,
        }
    }
}

impl PamLaunchState {
    pub fn load_default() -> Result<Self> {
        read_json_or_default(pam_launch_state_path()?)
    }

    pub fn save_default(&self) -> Result<()> {
        write_json(pam_launch_state_path()?, self)
    }
}

impl TrayPreferences {
    pub fn load_default() -> Result<Self> {
        let mut prefs: Self = read_json_or_default(tray_preferences_path()?)?;
        prefs.version = crate::prefs::preferences_version();
        Ok(prefs)
    }

    pub fn save_default(&self) -> Result<()> {
        crate::prefs::save_preferences(&tray_preferences_path()?, self)
    }

    pub fn is_favorite(&self, app_id: &str) -> bool {
        self.favorite_app_ids.iter().any(|value| value == app_id)
    }

    pub fn toggle_favorite(&mut self, app_id: &str) {
        if self.is_favorite(app_id) {
            self.favorite_app_ids.retain(|value| value != app_id);
        } else {
            self.favorite_app_ids.push(app_id.to_string());
            self.favorite_app_ids.sort();
            self.favorite_app_ids.dedup();
        }
    }

    pub fn record_recent_launch(&mut self, entry: RecentLaunchEntry) {
        self.recent_launches.retain(|existing| {
            !(existing.app_id == entry.app_id && existing.launcher == entry.launcher)
        });
        self.recent_launches.insert(0, entry);
        if self.recent_launches.len() > 12 {
            self.recent_launches.truncate(12);
        }
    }

    pub fn acknowledge_dlp_detection(&mut self, detected_at_unix: i64) {
        self.acknowledged_dlp_detection_unix = Some(detected_at_unix);
    }

    pub fn is_dlp_detection_acknowledged(&self, detected_at_unix: i64) -> bool {
        self.acknowledged_dlp_detection_unix
            .is_some_and(|acknowledged| acknowledged >= detected_at_unix)
    }
}

pub fn snapshot_session_cache() -> Result<SessionCacheSnapshot> {
    let path = session_state_path()?;
    let state = SessionState::load_default()?;
    let modified_at_unix_millis = file_modified_at_unix_millis(&path)?;
    Ok(SessionCacheSnapshot {
        session_count: state.sessions.len(),
        modified_at_unix_millis,
    })
}

pub fn wait_for_session_cache_update(
    previous: &SessionCacheSnapshot,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let current = snapshot_session_cache()?;
        if current.session_count != previous.session_count
            || current.modified_at_unix_millis != previous.modified_at_unix_millis
        {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(250));
    }
    Ok(())
}

impl TrayCommandQueue {
    pub fn load_default() -> Result<Self> {
        read_json_or_default(command_queue_path()?)
    }

    pub fn save_default(&self) -> Result<()> {
        write_json(command_queue_path()?, self)
    }

    pub fn push(&mut self, command: TrayCommand) {
        self.commands.push(QueuedTrayCommand {
            id: format!("tray-{}", now_unix()),
            created_at_unix: now_unix(),
            command,
        });
    }
}

/// Append one command to the agent's tray command queue.
pub fn queue_tray_command(command: TrayCommand) -> Result<()> {
    let mut queue = TrayCommandQueue::load_default()?;
    queue.push(command);
    queue.save_default()
}

pub fn upsert_launch_request_entry(entry: LaunchRequestEntry) -> Result<()> {
    let mut state = LaunchRequestState::load_default()?;
    let created_at = state
        .entries
        .iter()
        .find(|existing| existing.app_id == entry.app_id)
        .map(|existing| existing.created_at_unix)
        .unwrap_or(entry.created_at_unix);
    state
        .entries
        .retain(|existing| existing.app_id != entry.app_id);
    let mut updated = entry;
    updated.created_at_unix = created_at;
    updated.updated_at_unix = now_unix();
    state.entries.push(updated);
    state.save_default()
}

pub fn clear_launch_request_entry(app_id: &str) -> Result<()> {
    let mut state = LaunchRequestState::load_default()?;
    state.entries.retain(|entry| entry.app_id != app_id);
    state.save_default()
}

pub fn bookmark_cache_path() -> Result<PathBuf> {
    Ok(data_root()?.join("ztna-bookmarks.json"))
}

pub fn session_state_path() -> Result<PathBuf> {
    Ok(data_root()?.join("ztna-sessions.json"))
}

pub fn dlp_state_path() -> Result<PathBuf> {
    Ok(data_root()?.join("dlp-state.json"))
}

pub fn command_queue_path() -> Result<PathBuf> {
    Ok(data_root()?.join("ztna-tray-commands.json"))
}

pub fn pam_launch_state_path() -> Result<PathBuf> {
    Ok(data_root()?.join("ztna-pam-launches.json"))
}

pub fn launch_request_state_path() -> Result<PathBuf> {
    Ok(data_root()?.join("ztna-launch-requests.json"))
}

pub fn tray_preferences_path() -> Result<PathBuf> {
    Ok(data_root()?.join("ztna-tray-preferences.json"))
}

pub fn tray_heartbeat_path() -> Result<PathBuf> {
    Ok(data_root()?.join("ztna-tray-heartbeat"))
}

pub fn tray_shutdown_marker_path() -> Result<PathBuf> {
    Ok(data_root()?.join("ztna-tray-shutdown"))
}

fn data_root() -> Result<PathBuf> {
    if let Ok(raw) = std::env::var("EGUARD_TRAY_DATA_DIR") {
        if !raw.trim().is_empty() {
            let path = PathBuf::from(raw.trim());
            fs::create_dir_all(&path)
                .with_context(|| format!("create tray data dir {}", path.display()))?;
            return Ok(path);
        }
    }

    #[cfg(target_os = "windows")]
    {
        // Shared dir written by the agent service (bookmarks/sessions). The service
        // hardens C:\ProgramData\eGuard to SYSTEM/Administrators, so a non-elevated
        // tray may not be able to create/write here. Prefer it when usable, otherwise
        // fall back to the per-user LocalAppData dir so the tray still launches
        // (the agent grants Users modify on the shared dir on its next tick).
        let shared = PathBuf::from(r"C:\ProgramData\eGuard\tray");
        if fs::create_dir_all(&shared).is_ok() && dir_is_writable(&shared) {
            return Ok(shared);
        }
        let base = dirs::data_local_dir().ok_or_else(|| anyhow!("resolve local data dir"))?;
        let path = base.join("eGuard").join("tray");
        fs::create_dir_all(&path)
            .with_context(|| format!("create tray data dir {} (shared dir {} not writable)", path.display(), shared.display()))?;
        return Ok(path);
    }

    let base = dirs::data_local_dir().ok_or_else(|| anyhow!("resolve local data dir"))?;
    let path = base.join("eGuard").join("tray");
    fs::create_dir_all(&path)
        .with_context(|| format!("create tray data dir {}", path.display()))?;
    Ok(path)
}

#[cfg(target_os = "windows")]
fn dir_is_writable(dir: &std::path::Path) -> bool {
    let probe = dir.join(format!(".write-probe-{}", std::process::id()));
    match fs::OpenOptions::new().write(true).create(true).truncate(true).open(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn read_json_or_default<T>(path: PathBuf) -> Result<T>
where
    T: serde::de::DeserializeOwned + Default,
{
    if !path.exists() {
        return Ok(T::default());
    }
    let raw = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_str(&raw).with_context(|| format!("parse {}", path.display()))
}

fn write_json<T>(path: PathBuf, value: &T) -> Result<()>
where
    T: Serialize,
{
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    let raw = serde_json::to_string_pretty(value)?;
    fs::write(&path, raw).with_context(|| format!("write {}", path.display()))
}

fn default_health() -> String {
    "unknown".to_string()
}

fn default_status() -> String {
    "active".to_string()
}

fn first_non_empty<'a>(value: &'a str, fallback: &'a str) -> &'a str {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        fallback
    } else {
        trimmed
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn file_modified_at_unix_millis(path: &PathBuf) -> Result<Option<u128>> {
    if !path.exists() {
        return Ok(None);
    }
    let modified = fs::metadata(path)
        .with_context(|| format!("metadata {}", path.display()))?
        .modified()
        .with_context(|| format!("modified {}", path.display()))?
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    Ok(Some(modified))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::Duration;

    use super::{
        bookmark_cache_path, dlp_state_path, normalized_dlp_status, snapshot_bookmark_cache,
        wait_for_bookmark_cache_update, write_json, BookmarkEntry, BookmarkState, DlpState,
        TrayCommand, TrayCommandQueue, TrayPreferences,
    };

    #[test]
    fn dlp_status_normalization_fails_safe() {
        assert_eq!(normalized_dlp_status("active", true, true), "active");
        assert_eq!(normalized_dlp_status("active", true, false), "degraded");
        assert_eq!(normalized_dlp_status("unexpected", true, true), "degraded");
        assert_eq!(normalized_dlp_status("active", false, true), "disabled");
    }

    #[test]
    fn dlp_state_loads_agent_status() {
        let _guard = crate::test_env::lock();
        let tray_dir = std::env::temp_dir().join("eguard-tray-dlp-state-test");
        let _ = fs::remove_dir_all(&tray_dir);
        std::env::set_var("EGUARD_TRAY_DATA_DIR", &tray_dir);
        fs::create_dir_all(&tray_dir).expect("create tray dir");
        fs::write(
            dlp_state_path().expect("dlp path"),
            r#"{"enabled":true,"scanner_loaded":true,"max_file_scan_size_mb":10,"status":"active"}"#,
        )
        .expect("write dlp state");

        let state = DlpState::load_default().expect("load DLP state");
        assert!(state.enabled);
        assert!(state.scanner_loaded);
        assert_eq!(state.max_file_scan_size_mb, 10);
        assert_eq!(state.status, "active");
    }

    #[test]
    fn dlp_acknowledgement_only_covers_same_or_older_detection() {
        let mut preferences = TrayPreferences::default();
        assert!(!preferences.is_dlp_detection_acknowledged(100));

        preferences.acknowledge_dlp_detection(100);
        assert!(preferences.is_dlp_detection_acknowledged(99));
        assert!(preferences.is_dlp_detection_acknowledged(100));
        assert!(!preferences.is_dlp_detection_acknowledged(101));
    }

    #[test]
    fn bookmark_state_defaults_when_missing() {
        let _guard = crate::test_env::lock();
        std::env::set_var(
            "EGUARD_TRAY_DATA_DIR",
            std::env::temp_dir().join("eguard-tray-state-test-1"),
        );
        let state = BookmarkState::load_default().expect("load bookmarks");
        assert!(state.bookmarks.is_empty());
    }

    #[test]
    fn queue_push_records_command() {
        let mut queue = TrayCommandQueue::default();
        queue.push(TrayCommand::DisconnectAll);
        assert_eq!(queue.commands.len(), 1);
    }

    #[test]
    fn wait_for_bookmark_cache_update_observes_rewrite() {
        let _guard = crate::test_env::lock();
        let tray_dir = std::env::temp_dir().join("eguard-tray-state-test-refresh");
        let _ = fs::remove_dir_all(&tray_dir);
        std::env::set_var("EGUARD_TRAY_DATA_DIR", &tray_dir);

        let initial = BookmarkState {
            version: "v1".to_string(),
            bookmarks: vec![BookmarkEntry {
                app_id: "app-1".to_string(),
                name: "App One".to_string(),
                icon: None,
                app_type: "http".to_string(),
                description: None,
                health_status: "healthy".to_string(),
                launch_uri: "eguard-ztna://launch?app_id=app-1".to_string(),
                launcher_supported: true,
                target_host: Some("host-1".to_string()),
                target_port: Some(80),
                display_hint: None,
                user_hint: None,
                credentials: Vec::new(),
                policy_decision: None,
                policy_reason: None,
            }],
        };
        write_json(bookmark_cache_path().expect("bookmark path"), &initial)
            .expect("write initial state");
        let snapshot = snapshot_bookmark_cache().expect("initial snapshot");

        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(150));
            let updated = BookmarkState {
                version: "v2".to_string(),
                bookmarks: Vec::new(),
            };
            write_json(bookmark_cache_path().expect("bookmark path"), &updated)
                .expect("write updated state");
        });

        wait_for_bookmark_cache_update(&snapshot, Duration::from_secs(2)).expect("wait for update");
        let latest = BookmarkState::load_default().expect("load latest state");
        assert_eq!(latest.version, "v2");
    }
}
