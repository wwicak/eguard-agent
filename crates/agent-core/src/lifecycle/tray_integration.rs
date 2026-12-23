use std::fs;
use std::path::PathBuf;

use agent_api::SharedSettings;
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use grpc_client::{BookmarkCredential, ZtnaBookmarkListEnvelope};
use pam::PamHttpClient;
use serde::{Deserialize, Serialize};
use tokio::time::{timeout, Duration};
use tracing::{info, warn};
use ztna::TunnelClientConfig;

use super::AgentRuntime;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct TrayCommandQueue {
    #[serde(default)]
    commands: Vec<QueuedTrayCommand>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct QueuedTrayCommand {
    id: String,
    created_at_unix: i64,
    command: TrayCommand,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum TrayCommand {
    Disconnect {
        session_id: String,
    },
    /// Per-app disconnect: closes the app's session and drops any pending
    /// (not yet granted) target so it is not re-requested.
    CloseApp {
        app_id: String,
    },
    DisconnectAll,
    DisableTransport,
    EnableTransport,
    Refresh,
    OpenApp {
        app_id: String,
        #[serde(default)]
        forward_host: Option<String>,
        #[serde(default)]
        forward_port: Option<u16>,
    },
    CleanupPamLaunch {
        checkout_id: i64,
    },
    CleanupAllPamLaunches,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct BookmarkState {
    #[serde(default)]
    version: String,
    #[serde(default)]
    bookmarks: Vec<BookmarkEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BookmarkEntry {
    app_id: String,
    name: String,
    #[serde(default)]
    icon: Option<String>,
    app_type: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default = "default_health")]
    health_status: String,
    launch_uri: String,
    #[serde(default)]
    launcher_supported: bool,
    #[serde(default)]
    target_host: Option<String>,
    #[serde(default)]
    target_port: Option<u32>,
    #[serde(default)]
    display_hint: Option<String>,
    #[serde(default)]
    user_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    credentials: Vec<BookmarkCredential>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy_decision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct SessionState {
    #[serde(default)]
    sessions: Vec<SessionEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PamLaunchState {
    #[serde(default)]
    entries: Vec<PamLaunchEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DlpTrayState {
    enabled: bool,
    scanner_loaded: bool,
    max_file_scan_size_mb: usize,
    status: String,
    last_detection_unix: Option<i64>,
    last_rule_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PamLaunchEntry {
    checkout_id: i64,
    #[serde(default)]
    app_id: String,
    #[serde(default)]
    launcher_kind: String,
    #[serde(default)]
    process_id: Option<u32>,
    #[serde(default)]
    target_host: String,
    #[serde(default)]
    cleanup_paths: Vec<String>,
    #[serde(default)]
    started_at_unix: i64,
    #[serde(default)]
    base_url: Option<String>,
    /// Executable launched by the tray; kept so rewriting the state file does
    /// not drop the tray's PID-reuse guard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_exe: Option<String>,
}

/// Browser-rendered bastion session (Guacamole) started by the tray. Written by
/// the tray (`ztna-bastion-launches.json`); the agent lists it as a session and
/// ends it on the controller when the user disconnects. Never holds the URL.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct BastionLaunchEntry {
    session_id: String,
    #[serde(default)]
    app_id: String,
    #[serde(default)]
    mode: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    started_at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct BastionLaunchState {
    #[serde(default)]
    entries: Vec<BastionLaunchEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SessionEntry {
    session_id: String,
    app_id: String,
    #[serde(default)]
    app_name: String,
    #[serde(default)]
    transport: String,
    #[serde(default = "default_status")]
    status: String,
    #[serde(default)]
    started_at: Option<i64>,
    #[serde(default)]
    last_activity_at: Option<i64>,
    #[serde(default)]
    last_outcome: Option<String>,
    #[serde(default)]
    local_url: Option<String>,
    #[serde(default)]
    bytes_tx: Option<i64>,
    #[serde(default)]
    bytes_rx: Option<i64>,
    #[serde(default)]
    active_connections: Option<i32>,
    #[serde(default)]
    tunnel_latency_ms: Option<i32>,
}

impl AgentRuntime {
    pub(super) async fn apply_pending_tray_commands(&mut self) -> Result<()> {
        self.apply_tray_commands().await
    }

    pub(super) async fn sync_tray_state(&mut self, now_unix: i64) -> Result<()> {
        if let Err(err) = self.shared_tray_settings().publish() {
            warn!(error = %format!("{err:#}"), "failed to share agent settings with the tray");
        }
        self.apply_tray_commands().await?;
        self.write_tray_dlp_state()?;
        // Avoid control-plane I/O on every agent tick when ZTNA is disabled.
        // Besides being unnecessary, probing the controller here makes the
        // runtime tick latency depend on network connection failure/timeout.
        if !self.config.ztna_enabled {
            return Ok(());
        }
        self.reconcile_pam_runtime_state().await?;
        self.reconcile_ztna_sessions_with_controller_if_due(now_unix)
            .await;
        self.write_tray_bookmark_state().await?;
        self.write_tray_session_state(now_unix).await?;
        Ok(())
    }

    async fn apply_tray_commands(&mut self) -> Result<()> {
        let path = command_queue_path()?;
        if std::env::var("EGUARD_DEBUG_TICK_LOG")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .is_some()
        {
            info!(path = %path.display(), "tray command queue load start");
        }
        let mut queue = read_json_or_default::<TrayCommandQueue>(&path)?;
        if std::env::var("EGUARD_DEBUG_TICK_LOG")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .is_some()
        {
            info!(path = %path.display(), command_count = queue.commands.len(), "tray command queue load complete");
        }
        if queue.commands.is_empty() {
            return Ok(());
        }

        let mut pending = Vec::new();
        for queued in queue.commands.drain(..) {
            if let Err(err) = self.apply_tray_command(&queued.command).await {
                warn!(command_id = %queued.id, error = %err, "failed to apply tray command");
                pending.push(queued);
            }
        }

        queue.commands = pending;
        if std::env::var("EGUARD_DEBUG_TICK_LOG")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .is_some()
        {
            info!(path = %path.display(), pending_count = queue.commands.len(), "tray command queue write start");
        }
        write_json(&path, &queue)?;
        if std::env::var("EGUARD_DEBUG_TICK_LOG")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .is_some()
        {
            info!(path = %path.display(), pending_count = queue.commands.len(), "tray command queue write complete");
        }
        Ok(())
    }

    async fn write_tray_bookmark_state(&mut self) -> Result<()> {
        let path = bookmark_state_path()?;
        let payload = match timeout(Duration::from_secs(10), self.client.fetch_ztna_bookmarks())
            .await
        {
            Ok(Ok(payload)) => payload,
            Ok(Err(err)) => {
                warn!(error = %err, refresh_pending = self.tray_bookmark_refresh_pending, "failed to fetch ztna bookmarks for tray cache");
                if path.exists() {
                    return Ok(());
                }
                None
            }
            Err(_) => {
                warn!(
                    refresh_pending = self.tray_bookmark_refresh_pending,
                    "timed out fetching ztna bookmarks for tray cache"
                );
                if path.exists() {
                    return Ok(());
                }
                None
            }
        };
        // `None` means "no bookmark data yet" (HTTP transport, or cache just
        // cleared by Refresh); an empty server list arrives as `Some`. Keep the
        // last good cache rather than blanking the tray.
        let Some(payload) = payload else {
            if path.exists() {
                return Ok(());
            }
            return write_json(&path, &BookmarkState::default());
        };
        let state = bookmark_state_from_envelope(&payload);
        self.tray_bookmark_refresh_pending = false;
        write_json(&path, &state)
    }

    async fn apply_tray_command(&mut self, command: &TrayCommand) -> Result<()> {
        match command {
            TrayCommand::Disconnect { session_id } => {
                // Per-app disconnect: only this session's grant, listener and
                // routes go away; other sessions stay up.
                // Browser bastion sessions have no local grant or tunnel session.
                let bastion = self
                    .release_bastion_launches(|e| e.session_id == *session_id)
                    .await;
                let local = self
                    .close_ztna_session_id(session_id, "disconnected from tray request")
                    .await;
                if bastion == 0 && !local {
                    // Not tracked locally (bastion grant, agent restart, ...):
                    // release it on the controller so the tray entry goes away.
                    let released = self
                        .release_controller_sessions(|s| s.session_id == *session_id)
                        .await;
                    info!(requested_session_id = %session_id, released, "tray disconnect for untracked session released on controller");
                }
            }
            TrayCommand::CloseApp { app_id } => {
                let app_id = app_id.trim();
                if app_id.is_empty() {
                    return Ok(());
                }
                let bastion = self.release_bastion_launches(|e| e.app_id == app_id).await;
                // Always runs: it also clears a pending (not yet granted) target.
                let local = self
                    .close_ztna_app(app_id, "disconnected from tray request")
                    .await
                    .is_some();
                if bastion == 0 && !local {
                    let released = self
                        .release_controller_sessions(|s| s.app_id == app_id)
                        .await;
                    info!(
                        app_id,
                        released,
                        "tray close app: no local session; controller sessions released"
                    );
                }
            }
            TrayCommand::DisconnectAll => {
                self.stop_all_ztna_sessions("all sessions disconnected from tray request", false)
                    .await;
                let released = self.release_controller_sessions(|_| true).await;
                let bastion = self.release_bastion_launches(|_| true).await;
                info!(released, bastion, "cleared all ztna targets from disconnect all request");
            }
            TrayCommand::DisableTransport => {
                self.config.transport_mode = "http".to_string();
                // Targets are kept: apps reconnect after the request interval.
                self.stop_all_ztna_sessions("transport disabled from tray request", true)
                    .await;
                info!(transport = %self.config.transport_mode, "applied tray transport disable");
            }
            TrayCommand::EnableTransport => {
                self.config.transport_mode = "grpc".to_string();
                info!(transport = %self.config.transport_mode, "applied tray transport enable");
            }
            TrayCommand::Refresh => {
                self.client.set_cached_ztna_bookmarks(None);
                self.last_heartbeat_attempt_unix = None;
                self.tray_bookmark_refresh_pending = true;
                info!("received tray refresh request and forced bookmark refresh");
            }
            TrayCommand::OpenApp {
                app_id,
                forward_host,
                forward_port,
            } => {
                let app_id = app_id.trim();
                if !app_id.is_empty() {
                    let requested_forward_host = forward_host
                        .as_deref()
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .map(str::to_string);
                    // Adds or refreshes this app's session; other sessions stay up.
                    self.request_ztna_app(app_id, requested_forward_host, *forward_port);
                }
            }
            TrayCommand::CleanupPamLaunch { checkout_id } => {
                self.cleanup_single_pam_launch(*checkout_id, Some("agent_core_cleanup_command"))?;
            }
            TrayCommand::CleanupAllPamLaunches => {
                self.cleanup_all_pam_launches_now(Some("agent_core_cleanup_all"))?;
            }
        }
        Ok(())
    }

    pub(super) async fn write_tray_session_state(&self, now_unix: i64) -> Result<()> {
        let sessions = self.collect_tray_sessions(now_unix).await;
        write_json(&session_state_path()?, &SessionState { sessions })
    }

    /// Only values the signed-in user may see; `agent.conf` itself stays
    /// readable by administrators only.
    fn shared_tray_settings(&self) -> SharedSettings {
        let cfg = &self.config;
        let mut shared = SharedSettings::default();
        shared.set("agent", "id", &cfg.agent_id);
        shared.set("agent", "mode", super::runtime_mode_label(&cfg.mode));
        shared.set("agent", "server_addr", &cfg.server_addr);
        shared.set("inventory", "ownership", &cfg.device_ownership);
        shared.set("ztna", "enabled", cfg.ztna_enabled);
        shared.set("ztna", "controller_base_url", &cfg.ztna_controller_base_url);
        shared.set("ztna", "idle_timeout_secs", cfg.ztna_idle_timeout_secs);
        shared.set(
            "control_plane",
            "policy_refresh_interval_secs",
            cfg.policy_refresh_interval_secs,
        );
        shared.set(
            "compliance",
            "check_interval_secs",
            cfg.compliance_check_interval_secs,
        );
        shared.set(
            "compliance",
            "auto_remediate",
            cfg.compliance_auto_remediate,
        );
        shared.set(
            "response",
            "autonomous_response",
            cfg.response.autonomous_response,
        );
        shared.set(
            "self_protection",
            "prevent_uninstall",
            cfg.self_protection_prevent_uninstall,
        );
        shared.set("detection", "scan_on_create", cfg.detection_scan_on_create);
        shared.set(
            "detection",
            "memory_scan_enabled",
            cfg.detection_memory_scan_enabled,
        );
        shared.set(
            "detection",
            "kernel_integrity_enabled",
            cfg.detection_kernel_integrity_enabled,
        );
        shared
    }

    fn write_tray_dlp_state(&self) -> Result<()> {
        let status = if !self.config.dlp_enabled {
            "disabled"
        } else if self.dlp_scanner.is_some() {
            "active"
        } else {
            "degraded"
        };
        write_json(
            &dlp_state_path()?,
            &DlpTrayState {
                enabled: self.config.dlp_enabled,
                scanner_loaded: self.dlp_scanner.is_some(),
                max_file_scan_size_mb: self.config.dlp_max_file_scan_size_mb,
                status: status.to_string(),
                last_detection_unix: self.last_dlp_detection.as_ref().map(|(at, _)| *at),
                last_rule_id: self
                    .last_dlp_detection
                    .as_ref()
                    .map(|(_, rule_id)| rule_id.clone()),
            },
        )
    }

    async fn reconcile_pam_runtime_state(&mut self) -> Result<()> {
        if self.tick_count % 50 != 0 {
            return Ok(());
        }

        let path = pam_launch_state_path()?;
        let launch_state = read_json_or_default::<PamLaunchState>(&path)?;
        if launch_state.entries.is_empty() {
            return Ok(());
        }

        let base_url = self
            .config
            .ztna_controller_base_url
            .trim()
            .trim_end_matches('/')
            .to_string();
        if base_url.is_empty() {
            return Ok(());
        }

        let client = match PamHttpClient::new(base_url) {
            Ok(client) => client,
            Err(err) => {
                warn!(error = %err, "failed to initialize pam runtime client for reconciliation");
                return Ok(());
            }
        };
        let response = match client.list_checkouts().await {
            Ok(value) => value,
            Err(err) => {
                warn!(error = %err, "failed to fetch pam checkout list for reconciliation");
                return Ok(());
            }
        };

        let mut retained = Vec::new();
        let mut cleaned = 0usize;
        for entry in launch_state.entries {
            let status = response
                .checkouts
                .iter()
                .find(|checkout| checkout.id == entry.checkout_id)
                .map(|checkout| checkout.status.trim().to_ascii_lowercase());
            let requires_cleanup =
                !matches!(status.as_deref(), Some("active") | Some("pending_approval"));
            if requires_cleanup {
                cleanup_pam_launch_entry(&entry, Some("server_reconcile_cleanup"));
                cleaned += 1;
                continue;
            }
            retained.push(entry);
        }
        if cleaned > 0 {
            write_json(&path, &PamLaunchState { entries: retained })?;
        }
        Ok(())
    }

    /// End tray-recorded browser bastion sessions matching `matches` on the
    /// controller (`DELETE /api/v1/agent/ztna/bastion-sessions/<id>`). The local
    /// record is dropped even when the DELETE fails: the controller reaps
    /// expired sessions itself and a dead row must not pin the tray UI.
    /// Returns how many records matched.
    async fn release_bastion_launches<F>(&self, matches: F) -> usize
    where
        F: Fn(&BastionLaunchEntry) -> bool,
    {
        let Ok(path) = bastion_launch_state_path() else {
            return 0;
        };
        let state = match read_json_or_default::<BastionLaunchState>(&path) {
            Ok(state) => state,
            Err(err) => {
                warn!(error = %err, "bastion launch state unreadable; nothing released");
                return 0;
            }
        };
        let (matched, retained): (Vec<_>, Vec<_>) =
            state.entries.into_iter().partition(|entry| matches(entry));
        if matched.is_empty() {
            return 0;
        }
        if let Err(err) = write_json(&path, &BastionLaunchState { entries: retained }) {
            warn!(error = %err, "failed to update bastion launch state");
        }
        let client = PamHttpClient::new(self.config.ztna_controller_base_url.trim()).ok();
        for entry in &matched {
            let Some(client) = client.as_ref() else {
                warn!(session_id = %entry.session_id, "no controller client; bastion session left to expire");
                continue;
            };
            match timeout(
                Duration::from_secs(5),
                client.close_bastion_session(&entry.session_id),
            )
            .await
            {
                Ok(Ok(())) => info!(
                    session_id = %entry.session_id,
                    app_id = %entry.app_id,
                    mode = %entry.mode,
                    "bastion session closed on controller from tray request"
                ),
                Ok(Err(err)) => warn!(
                    session_id = %entry.session_id,
                    app_id = %entry.app_id,
                    error = %err,
                    "bastion session close failed; local record dropped, controller will expire it"
                ),
                Err(_) => warn!(
                    session_id = %entry.session_id,
                    app_id = %entry.app_id,
                    "bastion session close timed out; local record dropped, controller will expire it"
                ),
            }
        }
        matched.len()
    }

    /// Tray-recorded browser bastion sessions as session rows (no local URL,
    /// no tunnel counters; the controller owns their lifetime).
    fn bastion_launch_sessions(&self) -> Vec<SessionEntry> {
        let Ok(path) = bastion_launch_state_path() else {
            return Vec::new();
        };
        read_json_or_default::<BastionLaunchState>(&path)
            .unwrap_or_default()
            .entries
            .into_iter()
            .map(|entry| SessionEntry {
                session_id: entry.session_id,
                app_name: entry.app_id.clone(),
                app_id: entry.app_id,
                transport: format!("bastion-{}", entry.mode.trim().to_ascii_lowercase()),
                status: "active".to_string(),
                started_at: Some(entry.started_at_unix),
                last_activity_at: None,
                last_outcome: None,
                local_url: None,
                bytes_tx: None,
                bytes_rx: None,
                active_connections: None,
                tunnel_latency_ms: None,
            })
            .collect()
    }

    async fn collect_tray_sessions(&self, now_unix: i64) -> Vec<SessionEntry> {
        let mut sessions = self.collect_tunnel_tray_sessions(now_unix).await;
        sessions.extend(self.bastion_launch_sessions());
        sessions
    }

    async fn collect_tunnel_tray_sessions(&self, now_unix: i64) -> Vec<SessionEntry> {
        let remote = self.active_ztna_sessions_from_controller(now_unix).await;
        if self.ztna_sessions.is_empty() {
            // Nothing tracked locally (e.g. right after restart): show what the
            // controller still considers active for this agent.
            return remote.unwrap_or_default();
        }
        let mut sessions: Vec<SessionEntry> = self
            .ztna_sessions
            .sessions()
            .map(|(app_id, session)| SessionEntry {
                session_id: session.session_id.clone(),
                app_id: app_id.clone(),
                app_name: app_id.clone(),
                transport: session.grant.transport.clone(),
                status: "active".to_string(),
                started_at: Some(session.started_at),
                last_activity_at: Some(session.last_activity_unix()),
                last_outcome: self.ztna_last_outcome.clone(),
                local_url: session
                    .forward
                    .as_ref()
                    .map(|forward| format!("http://{}", forward.listen_addr)),
                bytes_tx: None,
                bytes_rx: None,
                active_connections: session.active_connections().map(|n| n as i32),
                tunnel_latency_ms: None,
            })
            .collect();
        for local in &mut sessions {
            let Some(r) = remote
                .iter()
                .flatten()
                .find(|r| r.session_id == local.session_id)
            else {
                continue;
            };
            local.bytes_tx = r.bytes_tx;
            local.bytes_rx = r.bytes_rx;
            local.tunnel_latency_ms = r.tunnel_latency_ms;
            if local.local_url.is_none() {
                // Direct routes bypass the forwarder; the gateway sees the traffic.
                local.active_connections = r.active_connections;
                local.last_activity_at = r.last_activity_at;
            }
        }
        sessions
    }

    /// Release controller-side active sessions of this agent matching `keep`.
    /// Returns how many were released.
    async fn release_controller_sessions<F>(&self, matches: F) -> usize
    where
        F: Fn(&SessionEntry) -> bool,
    {
        let Some(remote) = self.active_ztna_sessions_from_controller(super::timing::now_unix()).await else {
            return 0;
        };
        let mut released = 0;
        for session in remote.iter().filter(|s| matches(s)) {
            self.release_ztna_grant(&session.session_id).await;
            released += 1;
        }
        released
    }

    async fn active_ztna_sessions_from_controller(
        &self,
        now_unix: i64,
    ) -> Option<Vec<SessionEntry>> {
        if !self.config.ztna_enabled {
            return None;
        }
        let config = TunnelClientConfig {
            base_url: self.config.ztna_controller_base_url.clone(),
            request_timeout_secs: 5,
        };
        let client = ztna::TunnelClient::new(config).ok()?;
        let sessions = client.list_sessions().await.ok()?;
        let active = sessions
            .into_iter()
            // The endpoint only returns sessions of the authenticated agent.
            .filter(|session| session.status.trim().eq_ignore_ascii_case("active"))
            .map(|session| SessionEntry {
                session_id: session.session_id,
                app_id: session.app_id.clone(),
                app_name: session.app_id.clone(),
                transport: session.transport,
                status: if session.status.trim().is_empty() {
                    "active".to_string()
                } else {
                    session.status
                },
                started_at: parse_unix_timestamp(&session.created_at),
                last_activity_at: Some(
                    parse_unix_timestamp(&session.last_activity_at).unwrap_or(now_unix),
                ),
                last_outcome: self.ztna_last_outcome.clone(),
                local_url: self
                    .ztna_sessions
                    .session(&session.app_id)
                    .and_then(|s| s.forward.as_ref())
                    .map(|forward| format!("http://{}", forward.listen_addr)),
                bytes_tx: Some(session.bytes_tx),
                bytes_rx: Some(session.bytes_rx),
                active_connections: Some(session.active_connections),
                tunnel_latency_ms: Some(session.tunnel_latency_ms),
            })
            .collect::<Vec<_>>();
        Some(active)
    }

    /// After a controller restart local grants can outlive the controller's
    /// session table. Every ~30 s drop local sessions the controller no longer
    /// reports as active and requeue them so the app reconnects.
    async fn reconcile_ztna_sessions_with_controller_if_due(&mut self, now_unix: i64) {
        if self.ztna_sessions.is_empty() {
            return;
        }
        if self.ztna_controller_reconcile_at.is_some_and(|last| {
            now_unix.saturating_sub(last) < ZTNA_CONTROLLER_RECONCILE_INTERVAL_SECS
        }) {
            return;
        }
        self.ztna_controller_reconcile_at = Some(now_unix);
        // Network errors yield None: never tear sessions down on a failed fetch.
        let Some(remote) = self.active_ztna_sessions_from_controller(now_unix).await else {
            return;
        };
        let remote_ids: Vec<String> = remote.into_iter().map(|s| s.session_id).collect();
        self.close_sessions_missing_on_controller(&remote_ids, now_unix)
            .await;
    }

    async fn close_sessions_missing_on_controller(&mut self, remote_ids: &[String], now_unix: i64) {
        let local: Vec<(String, String, i64)> = self
            .ztna_sessions
            .sessions()
            .map(|(app, s)| (app.clone(), s.session_id.clone(), s.granted_at))
            .collect();
        for app in stale_local_ztna_apps(&local, remote_ids, now_unix) {
            if let Some(target) = self
                .close_ztna_app(&app, "session no longer active on controller")
                .await
            {
                self.ztna_sessions.requeue(&app, target, now_unix);
            }
        }
    }

    pub(super) fn queue_all_pam_launch_cleanup(&self) -> Result<()> {
        self.cleanup_all_pam_launches_now(Some("agent_shutdown_cleanup"))
    }

    fn cleanup_single_pam_launch(&self, checkout_id: i64, reason: Option<&str>) -> Result<()> {
        let path = pam_launch_state_path()?;
        let mut state = read_json_or_default::<PamLaunchState>(&path)?;
        let before = state.entries.len();
        let mut retained = Vec::new();
        for entry in state.entries.drain(..) {
            if entry.checkout_id == checkout_id {
                cleanup_pam_launch_entry(&entry, reason);
            } else {
                retained.push(entry);
            }
        }
        if retained.len() != before {
            write_json(&path, &PamLaunchState { entries: retained })?;
        }
        Ok(())
    }

    fn cleanup_all_pam_launches_now(&self, reason: Option<&str>) -> Result<()> {
        let path = pam_launch_state_path()?;
        let state = read_json_or_default::<PamLaunchState>(&path)?;
        for entry in &state.entries {
            cleanup_pam_launch_entry(entry, reason);
        }
        write_json(&path, &PamLaunchState::default())
    }
}

const ZTNA_CONTROLLER_RECONCILE_INTERVAL_SECS: i64 = 30;
/// Grace period: a fresh grant may not be listed by the controller yet.
const ZTNA_CONTROLLER_RECONCILE_MIN_AGE_SECS: i64 = 20;

/// Apps whose local session (`(app_id, session_id, granted_at)`) is older than
/// the grace period and absent from the controller's active session ids.
fn stale_local_ztna_apps(
    local: &[(String, String, i64)],
    remote_active_ids: &[String],
    now_unix: i64,
) -> Vec<String> {
    local
        .iter()
        .filter(|(_, session_id, granted_at)| {
            now_unix.saturating_sub(*granted_at) > ZTNA_CONTROLLER_RECONCILE_MIN_AGE_SECS
                && !remote_active_ids.iter().any(|id| id == session_id)
        })
        .map(|(app, _, _)| app.clone())
        .collect()
}

fn parse_unix_timestamp(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    DateTime::parse_from_rfc3339(trimmed)
        .ok()
        .map(|ts| ts.with_timezone(&Utc).timestamp())
}

fn session_state_path() -> Result<PathBuf> {
    Ok(tray_data_root()?.join("ztna-sessions.json"))
}

fn bookmark_state_path() -> Result<PathBuf> {
    Ok(tray_data_root()?.join("ztna-bookmarks.json"))
}

fn command_queue_path() -> Result<PathBuf> {
    Ok(tray_data_root()?.join("ztna-tray-commands.json"))
}

fn pam_launch_state_path() -> Result<PathBuf> {
    Ok(tray_data_root()?.join("ztna-pam-launches.json"))
}

fn bastion_launch_state_path() -> Result<PathBuf> {
    Ok(tray_data_root()?.join("ztna-bastion-launches.json"))
}

pub(super) fn dlp_state_path() -> Result<PathBuf> {
    Ok(tray_data_root()?.join("dlp-state.json"))
}

fn tray_data_root() -> Result<PathBuf> {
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
        let path = PathBuf::from(r"C:\ProgramData\eGuard\tray");
        fs::create_dir_all(&path)
            .with_context(|| format!("create tray data dir {}", path.display()))?;
        grant_tray_dir_to_users(&path);
        return Ok(path);
    }

    let base = dirs::data_local_dir().ok_or_else(|| anyhow::anyhow!("resolve local data dir"))?;
    let path = base.join("eGuard").join("tray");
    fs::create_dir_all(&path)
        .with_context(|| format!("create tray data dir {}", path.display()))?;
    Ok(path)
}

/// The agent service hardens `C:\ProgramData\eGuard` to SYSTEM/Administrators only
/// (self-protect ACLs). The tray runs in the interactive user's session with a
/// non-elevated token, so it would fail with "create tray data dir" and never
/// launch. Grant BUILTIN\Users modify on the `tray` subfolder only (SID form so
/// it is locale independent). No `/T`: files inherit the grant, while `/T` would
/// also make the protected agent API credentials file writable by users. Runs once per process; failures are logged, not fatal.
#[cfg(target_os = "windows")]
fn grant_tray_dir_to_users(path: &std::path::Path) {
    use std::sync::OnceLock;
    static DONE: OnceLock<()> = OnceLock::new();
    DONE.get_or_init(|| {
        let output = std::process::Command::new(r"C:\Windows\System32\icacls.exe")
            .arg(path)
            .args(["/grant", "*S-1-5-32-545:(OI)(CI)M", "/C", "/Q"])
            .output();
        match output {
            Ok(out) if out.status.success() => {
                tracing::info!(path = %path.display(), "tray data dir ACL: granted Users modify");
            }
            Ok(out) => tracing::warn!(
                path = %path.display(),
                status = ?out.status,
                stderr = %String::from_utf8_lossy(&out.stderr).trim(),
                "tray data dir ACL grant failed; tray may be unable to start"
            ),
            Err(err) => tracing::warn!(path = %path.display(), error = %err, "icacls spawn failed"),
        }
    });
}

fn read_json_or_default<T>(path: &PathBuf) -> Result<T>
where
    T: serde::de::DeserializeOwned + Default,
{
    if !path.exists() {
        return Ok(T::default());
    }
    let raw = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_str(&raw).with_context(|| format!("parse {}", path.display()))
}

fn write_json<T>(path: &PathBuf, value: &T) -> Result<()>
where
    T: Serialize,
{
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    let raw = serde_json::to_string_pretty(value)?;
    fs::write(path, raw).with_context(|| format!("write {}", path.display()))
}

fn default_status() -> String {
    "active".to_string()
}

fn default_health() -> String {
    "unknown".to_string()
}

fn cleanup_pam_launch_entry(entry: &PamLaunchEntry, reason: Option<&str>) {
    if let Some(pid) = entry.process_id {
        terminate_process(pid);
    }
    for path in &entry.cleanup_paths {
        let _ = fs::remove_file(path);
    }
    if entry.launcher_kind.trim().eq_ignore_ascii_case("rdp") {
        delete_cmdkey_rdp_credential(&entry.target_host);
    }
    if let Some(base_url) = entry.base_url.as_deref() {
        if let Ok(client) = PamHttpClient::new(base_url.to_string()) {
            let _ = tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current()
                    .block_on(client.checkin(entry.checkout_id, reason))
            });
        }
    }
}

fn terminate_process(pid: u32) {
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .status();
    }
}

fn delete_cmdkey_rdp_credential(target_host: &str) {
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("cmdkey")
            .arg(format!("/delete:TERMSRV/{target_host}"))
            .status();
    }
}

fn bookmark_state_from_envelope(payload: &ZtnaBookmarkListEnvelope) -> BookmarkState {
    BookmarkState {
        version: payload.version.clone(),
        bookmarks: payload
            .bookmarks
            .iter()
            .map(|bookmark| BookmarkEntry {
                app_id: bookmark.app_id.clone(),
                name: bookmark.name.clone(),
                icon: if bookmark.icon.trim().is_empty() {
                    None
                } else {
                    Some(bookmark.icon.clone())
                },
                app_type: bookmark.app_type.clone(),
                description: if bookmark.description.trim().is_empty() {
                    None
                } else {
                    Some(bookmark.description.clone())
                },
                health_status: if bookmark.health_status.trim().is_empty() {
                    default_health()
                } else {
                    bookmark.health_status.clone()
                },
                launch_uri: bookmark.launch_uri.clone(),
                launcher_supported: bookmark.launcher_supported,
                target_host: if bookmark.target_host.trim().is_empty() {
                    None
                } else {
                    Some(bookmark.target_host.clone())
                },
                target_port: if bookmark.target_port == 0 {
                    None
                } else {
                    Some(bookmark.target_port)
                },
                display_hint: if bookmark.display_hint.trim().is_empty() {
                    None
                } else {
                    Some(bookmark.display_hint.clone())
                },
                user_hint: if bookmark.user_hint.trim().is_empty() {
                    None
                } else {
                    Some(bookmark.user_hint.clone())
                },
                credentials: bookmark.credentials.clone(),
                policy_decision: bookmark.policy_decision.clone(),
                policy_reason: bookmark.policy_reason.clone(),
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use agent_api::SharedSettings;
    use std::fs;

    use super::{
        bastion_launch_state_path, bookmark_state_path, command_queue_path, dlp_state_path,
        read_json_or_default, session_state_path, write_json, BastionLaunchEntry,
        BastionLaunchState, BookmarkState, DlpTrayState, SessionState, TrayCommand,
        TrayCommandQueue,
    };
    use crate::config::AgentConfig;
    use crate::lifecycle::{shared_env_var_lock, AgentRuntime};
    use grpc_client::{BookmarkCredential, ZtnaBookmarkEnvelope, ZtnaBookmarkListEnvelope};
    use ztna::LocalForwardManager;

    #[tokio::test]
    async fn sync_tray_state_writes_active_session_cache() {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let tray_dir = std::env::temp_dir().join("eguard-agent-tray-sync-session");
        let _ = fs::remove_dir_all(&tray_dir);
        std::env::set_var("EGUARD_TRAY_DATA_DIR", &tray_dir);

        let mut cfg = AgentConfig::default();
        cfg.ztna_enabled = true;
        let mut runtime = AgentRuntime::new(cfg).expect("runtime");
        install_test_session(&mut runtime, "rdp-prod", "session-123", "10.1.0.1", true).await;

        runtime
            .sync_tray_state(1_700_000_100)
            .await
            .expect("sync tray state");

        let state: SessionState =
            read_json_or_default(&session_state_path().expect("session path"))
                .expect("read session state");
        assert_eq!(state.sessions.len(), 1);
        assert_eq!(state.sessions[0].session_id, "session-123");
        assert_eq!(state.sessions[0].app_id, "rdp-prod");
        assert!(state.sessions[0].local_url.is_some());
    }

    #[tokio::test]
    async fn tray_cache_and_heartbeat_list_all_concurrent_sessions() {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let tray_dir = std::env::temp_dir().join("eguard-agent-tray-sync-multi-session");
        let _ = fs::remove_dir_all(&tray_dir);
        std::env::set_var("EGUARD_TRAY_DATA_DIR", &tray_dir);

        let mut cfg = AgentConfig::default();
        cfg.ztna_enabled = true;
        let mut runtime = AgentRuntime::new(cfg).expect("runtime");
        install_test_session(&mut runtime, "rdp-prod", "s-rdp", "10.1.0.1", true).await;
        install_test_session(&mut runtime, "ssh-prod", "s-ssh", "10.2.0.1", false).await;

        runtime
            .write_tray_session_state(1_700_000_100)
            .await
            .expect("write sessions");
        let state: SessionState =
            read_json_or_default(&session_state_path().expect("session path")).expect("read");
        let ids: Vec<_> = state
            .sessions
            .iter()
            .map(|s| s.session_id.as_str())
            .collect();
        assert_eq!(ids, vec!["s-rdp", "s-ssh"]);

        let heartbeat = runtime.build_heartbeat_runtime_payload("active");
        let mut reported: Vec<_> = heartbeat
            .ztna_sessions
            .iter()
            .map(|s| (s.app_id.as_str(), s.session_id.as_str()))
            .collect();
        reported.sort();
        assert_eq!(reported, vec![("rdp-prod", "s-rdp"), ("ssh-prod", "s-ssh")]);
    }

    #[tokio::test]
    async fn disconnect_by_session_id_keeps_other_sessions() {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let tray_dir = std::env::temp_dir().join("eguard-agent-tray-disconnect-one");
        let _ = fs::remove_dir_all(&tray_dir);
        std::env::set_var("EGUARD_TRAY_DATA_DIR", &tray_dir);

        let mut cfg = AgentConfig::default();
        cfg.ztna_enabled = true;
        let mut runtime = AgentRuntime::new(cfg).expect("runtime");
        install_test_session(&mut runtime, "rdp-prod", "s-rdp", "10.1.0.1", true).await;
        install_test_session(&mut runtime, "ssh-prod", "s-ssh", "10.2.0.1", true).await;

        runtime
            .apply_tray_command(&TrayCommand::Disconnect {
                session_id: "s-rdp".into(),
            })
            .await
            .expect("disconnect");
        assert!(runtime.ztna_sessions.session("rdp-prod").is_none());
        assert_eq!(
            runtime
                .ztna_sessions
                .session("ssh-prod")
                .unwrap()
                .session_id,
            "s-ssh"
        );
        // Not re-requested on the next tick: the target is gone.
        runtime
            .ensure_ztna_tunnel_if_due(1_700_000_500)
            .await
            .expect("tick");
        assert!(runtime.ztna_sessions.session("rdp-prod").is_none());

        // Unknown session ids are ignored without touching active sessions.
        runtime
            .apply_tray_command(&TrayCommand::Disconnect {
                session_id: "nope".into(),
            })
            .await
            .expect("disconnect unknown");
        assert_eq!(runtime.ztna_sessions.sessions().count(), 1);
    }

    #[tokio::test]
    async fn close_app_closes_only_that_app() {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let tray_dir = std::env::temp_dir().join("eguard-agent-tray-close-app");
        let _ = fs::remove_dir_all(&tray_dir);
        std::env::set_var("EGUARD_TRAY_DATA_DIR", &tray_dir);

        let mut cfg = AgentConfig::default();
        cfg.ztna_enabled = true;
        let mut runtime = AgentRuntime::new(cfg).expect("runtime");
        install_test_session(&mut runtime, "rdp-prod", "s-rdp", "10.1.0.1", true).await;
        install_test_session(&mut runtime, "ssh-prod", "s-ssh", "10.2.0.1", true).await;

        runtime
            .apply_tray_command(&TrayCommand::CloseApp {
                app_id: "rdp-prod".into(),
            })
            .await
            .expect("close app");
        assert!(runtime.ztna_sessions.session("rdp-prod").is_none());
        assert!(runtime.ztna_sessions.target("rdp-prod").is_none());
        assert_eq!(
            runtime
                .ztna_sessions
                .session("ssh-prod")
                .unwrap()
                .session_id,
            "s-ssh"
        );
    }

    #[tokio::test]
    async fn close_app_clears_pending_only_target() {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let mut runtime = AgentRuntime::new(AgentConfig::default()).expect("runtime");
        runtime
            .apply_tray_command(&TrayCommand::OpenApp {
                app_id: "rdp-prod".into(),
                forward_host: None,
                forward_port: None,
            })
            .await
            .expect("open app");
        assert!(runtime.ztna_sessions.target("rdp-prod").is_some());

        runtime
            .apply_tray_command(&TrayCommand::CloseApp {
                app_id: "rdp-prod".into(),
            })
            .await
            .expect("close app");
        assert!(runtime.ztna_sessions.target("rdp-prod").is_none());
    }

    #[tokio::test]
    async fn close_app_unknown_app_is_noop() {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let tray_dir = std::env::temp_dir().join("eguard-agent-tray-close-unknown");
        let _ = fs::remove_dir_all(&tray_dir);
        std::env::set_var("EGUARD_TRAY_DATA_DIR", &tray_dir);

        let mut runtime = AgentRuntime::new(AgentConfig::default()).expect("runtime");
        install_test_session(&mut runtime, "ssh-prod", "s-ssh", "10.2.0.1", true).await;
        runtime
            .apply_tray_command(&TrayCommand::CloseApp {
                app_id: "nope".into(),
            })
            .await
            .expect("close unknown");
        assert_eq!(runtime.ztna_sessions.sessions().count(), 1);
    }

    #[test]
    fn close_app_command_round_trips_as_snake_case() {
        let json = serde_json::to_value(TrayCommand::CloseApp {
            app_id: "a1".into(),
        })
        .unwrap();
        assert_eq!(
            json,
            serde_json::json!({"type": "close_app", "app_id": "a1"})
        );
    }

    #[test]
    fn stale_local_ztna_apps_respects_grace_period_and_remote_list() {
        let local = vec![
            ("old-missing".to_string(), "s1".to_string(), 1_000),
            ("old-present".to_string(), "s2".to_string(), 1_000),
            ("fresh-missing".to_string(), "s3".to_string(), 1_090),
        ];
        let remote = vec!["s2".to_string()];
        assert_eq!(
            super::stale_local_ztna_apps(&local, &remote, 1_100),
            vec!["old-missing".to_string()]
        );
    }

    #[tokio::test]
    async fn sessions_missing_on_controller_are_closed_and_requeued() {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let tray_dir = std::env::temp_dir().join("eguard-agent-tray-controller-reconcile");
        let _ = fs::remove_dir_all(&tray_dir);
        std::env::set_var("EGUARD_TRAY_DATA_DIR", &tray_dir);

        let mut runtime = AgentRuntime::new(AgentConfig::default()).expect("runtime");
        install_test_session(&mut runtime, "rdp-prod", "s-rdp", "10.1.0.1", true).await;
        install_test_session(&mut runtime, "ssh-prod", "s-ssh", "10.2.0.1", true).await;

        // Fake controller list: only the SSH session survived the restart.
        let now = 1_700_000_100;
        runtime
            .close_sessions_missing_on_controller(&["s-ssh".to_string()], now)
            .await;
        assert!(runtime.ztna_sessions.session("rdp-prod").is_none());
        let pending = runtime
            .ztna_sessions
            .target("rdp-prod")
            .expect("requeued target");
        assert_eq!(pending.target.port, Some(22));
        assert!(runtime.ztna_sessions.session("ssh-prod").is_some());
    }

    #[tokio::test]
    async fn controller_reconcile_skips_on_network_error() {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let tray_dir = std::env::temp_dir().join("eguard-agent-tray-controller-offline");
        let _ = fs::remove_dir_all(&tray_dir);
        std::env::set_var("EGUARD_TRAY_DATA_DIR", &tray_dir);

        let mut cfg = AgentConfig::default();
        cfg.ztna_enabled = true;
        cfg.ztna_controller_base_url = "http://127.0.0.1:9".to_string();
        let mut runtime = AgentRuntime::new(cfg).expect("runtime");
        install_test_session(&mut runtime, "rdp-prod", "s-rdp", "10.1.0.1", true).await;

        runtime
            .reconcile_ztna_sessions_with_controller_if_due(1_700_000_100)
            .await;
        assert!(runtime.ztna_sessions.session("rdp-prod").is_some());
        assert_eq!(runtime.ztna_controller_reconcile_at, Some(1_700_000_100));
    }

    fn ztna_runtime(server: &agent_api::test_support::MockServer) -> AgentRuntime {
        let mut cfg = AgentConfig::default();
        cfg.agent_id = "agent-stale".to_string();
        cfg.ztna_enabled = true;
        cfg.ztna_agent_wg_public_key = Some("wg-key".to_string());
        cfg.ztna_controller_base_url = server.url().to_string();
        AgentRuntime::new(cfg).expect("runtime")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn missing_token_drops_pending_app_without_calling_the_server() {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let dir = tempfile::tempdir().expect("temp dir");
        std::env::set_var("EGUARD_TRAY_DATA_DIR", dir.path());
        let server = agent_api::test_support::MockServer::start(200, "{}");
        let mut runtime = ztna_runtime(&server);
        runtime.request_ztna_app("rdp-prod", None, None);

        runtime
            .ensure_ztna_tunnel_if_due(1_700_000_000)
            .await
            .expect("tick must survive");

        assert!(server.requests().is_empty());
        assert!(runtime.ztna_sessions.target("rdp-prod").is_none());
        assert!(runtime
            .ztna_last_outcome
            .as_deref()
            .is_some_and(|text| text.contains("admin portal")));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejected_token_is_not_retried_every_interval() {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let dir = tempfile::tempdir().expect("temp dir");
        std::env::set_var("EGUARD_TRAY_DATA_DIR", dir.path());
        agent_api::test_support::store_with(dir.path(), "agent-1", "revoked");
        let server = agent_api::test_support::MockServer::start(
            401,
            r#"{"error":"agent_authentication_required"}"#,
        );
        let mut runtime = ztna_runtime(&server);
        runtime.request_ztna_app("rdp-prod", None, None);

        for tick in 0..5 {
            runtime
                .ensure_ztna_tunnel_if_due(1_700_000_000 + tick * 60)
                .await
                .expect("tick must survive");
        }

        assert_eq!(server.requests().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn own_sessions_are_kept_when_the_configured_agent_id_is_stale() {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let dir = tempfile::tempdir().expect("temp dir");
        std::env::set_var("EGUARD_TRAY_DATA_DIR", dir.path());
        agent_api::test_support::store_with(dir.path(), "agent-1", "token-1");
        let server = agent_api::test_support::MockServer::start(
            200,
            r#"{"sessions":[{"session_id":"s-1","agent_id":"agent-1","app_id":"rdp-prod","status":"active"}]}"#,
        );
        let runtime = ztna_runtime(&server);

        let sessions = runtime
            .active_ztna_sessions_from_controller(1_700_000_000)
            .await
            .expect("controller sessions");
        assert_eq!(sessions.len(), 1);
    }

    #[tokio::test]
    async fn sync_tray_state_shares_settings_without_secrets() {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let dir = tempfile::tempdir().expect("temp dir");
        std::env::set_var("EGUARD_TRAY_DATA_DIR", dir.path());

        let mut cfg = AgentConfig::default();
        cfg.server_addr = "10.0.0.5:50053".to_string();
        cfg.enrollment_token = Some("enroll-secret".to_string());
        let mut runtime = AgentRuntime::new(cfg).expect("runtime");
        runtime
            .sync_tray_state(1_700_000_100)
            .await
            .expect("sync tray state");

        let shared = SharedSettings::load();
        assert_eq!(shared.get("agent", "server_addr"), Some("10.0.0.5:50053"));
        assert_eq!(shared.get("ztna", "enabled"), Some("false"));
        let raw = fs::read_to_string(SharedSettings::path()).expect("shared settings");
        assert!(!raw.contains("enroll-secret") && !raw.contains("token"));
    }

    #[tokio::test]
    async fn sync_tray_state_writes_privacy_safe_dlp_bridge() {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let tray_dir = std::env::temp_dir().join("eguard-agent-tray-sync-dlp");
        let _ = fs::remove_dir_all(&tray_dir);
        std::env::set_var("EGUARD_TRAY_DATA_DIR", &tray_dir);

        let mut cfg = AgentConfig::default();
        cfg.dlp_enabled = true;
        cfg.dlp_max_file_scan_size_mb = 10;
        // Missing rule pack -> scanner not loaded -> degraded (empty path would
        // load the embedded default rules).
        cfg.dlp_rules_path = tray_dir.join("missing-rules.json").display().to_string();
        let mut runtime = AgentRuntime::new(cfg).expect("runtime");
        runtime.last_dlp_detection = Some((1_700_000_001, "id.nik".to_string()));

        runtime
            .sync_tray_state(1_700_000_100)
            .await
            .expect("sync tray state");

        let path = dlp_state_path().expect("DLP path");
        let raw = fs::read_to_string(&path).expect("read raw DLP state");
        let state: DlpTrayState = serde_json::from_str(&raw).expect("parse DLP state");
        assert!(state.enabled);
        assert!(!state.scanner_loaded);
        assert_eq!(state.status, "degraded");
        assert_eq!(state.last_detection_unix, Some(1_700_000_001));
        assert_eq!(state.last_rule_id.as_deref(), Some("id.nik"));

        for forbidden in ["content", "path", "evidence", "sha256", "hash"] {
            assert!(
                !raw.to_ascii_lowercase().contains(forbidden),
                "leaked {forbidden}"
            );
        }
    }

    #[tokio::test]
    async fn sync_tray_state_writes_bookmark_cache() {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let tray_dir = std::env::temp_dir().join("eguard-agent-tray-sync-bookmarks");
        let _ = fs::remove_dir_all(&tray_dir);
        std::env::set_var("EGUARD_TRAY_DATA_DIR", &tray_dir);

        // Bookmarks are pushed over gRPC (HTTP has no bookmark cache), and the
        // tray sync only touches the control plane when ZTNA is enabled.
        let mut cfg = AgentConfig::default();
        cfg.transport_mode = "grpc".to_string();
        cfg.ztna_enabled = true;
        let mut runtime = AgentRuntime::new(cfg).expect("runtime");
        runtime
            .client
            .set_cached_ztna_bookmarks(Some(ZtnaBookmarkListEnvelope {
                version: "v1".to_string(),
                generated_at_unix: 1_700_000_000,
                bookmarks: vec![ZtnaBookmarkEnvelope {
                    app_id: "app-1".to_string(),
                    name: "Prod SSH".to_string(),
                    icon: "terminal".to_string(),
                    app_type: "ssh".to_string(),
                    description: "Production jump host".to_string(),
                    health_status: "healthy".to_string(),
                    launch_uri: "eguard-ztna://launch?app_id=app-1&app_type=ssh&target=host"
                        .to_string(),
                    launcher_supported: true,
                    target_host: "host".to_string(),
                    target_port: 22,
                    display_hint: String::new(),
                    user_hint: "admin".to_string(),
                    credentials: vec![BookmarkCredential {
                        id: 42,
                        label: "Prod root".to_string(),
                        username: "root".to_string(),
                        credential_type: "password".to_string(),
                    }],
                    policy_decision: Some("deny".to_string()),
                    policy_reason: Some("device not compliant".to_string()),
                }],
            }));

        runtime
            .sync_tray_state(1_700_000_100)
            .await
            .expect("sync tray state");

        let state: BookmarkState =
            read_json_or_default(&bookmark_state_path().expect("bookmark path"))
                .expect("read bookmark state");
        assert_eq!(state.version, "v1");
        assert_eq!(state.bookmarks.len(), 1);
        assert_eq!(state.bookmarks[0].app_id, "app-1");
        assert_eq!(state.bookmarks[0].app_type, "ssh");
        assert_eq!(state.bookmarks[0].credentials.len(), 1);
        assert_eq!(state.bookmarks[0].credentials[0].id, 42);
        assert_eq!(state.bookmarks[0].credentials[0].username, "root");
        assert_eq!(state.bookmarks[0].policy_decision.as_deref(), Some("deny"));
        assert_eq!(
            state.bookmarks[0].policy_reason.as_deref(),
            Some("device not compliant")
        );

        let raw: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(bookmark_state_path().expect("bookmark path"))
                .expect("read raw bookmark json"),
        )
        .expect("parse raw bookmark json");
        let entry = &raw["bookmarks"][0];
        assert_eq!(entry["credentials"][0]["label"], "Prod root");
        assert_eq!(entry["credentials"][0]["credential_type"], "password");
        assert_eq!(entry["policy_decision"], "deny");
        assert_eq!(entry["policy_reason"], "device not compliant");
    }

    #[tokio::test]
    async fn sync_tray_state_drains_disconnect_all_command() {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let tray_dir = std::env::temp_dir().join("eguard-agent-tray-sync-disconnect");
        let _ = fs::remove_dir_all(&tray_dir);
        std::env::set_var("EGUARD_TRAY_DATA_DIR", &tray_dir);

        let mut cfg = AgentConfig::default();
        cfg.ztna_enabled = true;
        let mut runtime = AgentRuntime::new(cfg).expect("runtime");
        install_test_session(&mut runtime, "ssh-prod", "session-456", "10.1.0.1", true).await;
        install_test_session(&mut runtime, "rdp-prod", "session-789", "10.2.0.1", true).await;

        let queue = TrayCommandQueue {
            commands: vec![super::QueuedTrayCommand {
                id: "cmd-1".to_string(),
                created_at_unix: 1,
                command: TrayCommand::DisconnectAll,
            }],
        };
        super::write_json(&command_queue_path().expect("queue path"), &queue).expect("write queue");

        runtime
            .sync_tray_state(1_700_000_200)
            .await
            .expect("sync tray state");

        let queue: TrayCommandQueue =
            read_json_or_default(&command_queue_path().expect("queue path")).expect("read queue");
        let state: SessionState =
            read_json_or_default(&session_state_path().expect("session path"))
                .expect("read session state");
        assert!(queue.commands.is_empty());
        assert!(state.sessions.is_empty());
        assert!(runtime.ztna_sessions.is_empty());
    }

    #[tokio::test]
    async fn sync_tray_state_writes_empty_bookmark_cache_when_offline() {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let tray_dir = std::env::temp_dir().join("eguard-agent-tray-sync-bookmarks-offline");
        let _ = fs::remove_dir_all(&tray_dir);
        std::env::set_var("EGUARD_TRAY_DATA_DIR", &tray_dir);

        let cfg = AgentConfig::default();
        let mut runtime = AgentRuntime::new(cfg).expect("runtime");
        runtime.client.set_online(false);

        runtime
            .sync_tray_state(1_700_000_300)
            .await
            .expect("sync tray state");

        let state: BookmarkState =
            read_json_or_default(&bookmark_state_path().expect("bookmark path"))
                .expect("read bookmark state");
        assert!(state.bookmarks.is_empty());
    }

    #[tokio::test]
    async fn refresh_command_clears_cached_bookmarks_and_forces_heartbeat_due() {
        let _guard = shared_env_var_lock().lock().expect("env lock");

        let mut runtime = AgentRuntime::new(AgentConfig::default()).expect("runtime");
        runtime.last_heartbeat_attempt_unix = Some(1_700_000_000);
        runtime
            .client
            .set_cached_ztna_bookmarks(Some(ZtnaBookmarkListEnvelope {
                version: "v1".to_string(),
                generated_at_unix: 1_700_000_000,
                bookmarks: vec![ZtnaBookmarkEnvelope {
                    app_id: "app-1".to_string(),
                    name: "Prod SSH".to_string(),
                    icon: "terminal".to_string(),
                    app_type: "ssh".to_string(),
                    description: "Production jump host".to_string(),
                    health_status: "healthy".to_string(),
                    launch_uri: "eguard-ztna://launch?app_id=app-1&app_type=ssh&target=host"
                        .to_string(),
                    launcher_supported: true,
                    target_host: "host".to_string(),
                    target_port: 22,
                    display_hint: String::new(),
                    user_hint: "admin".to_string(),
                    ..Default::default()
                }],
            }));

        runtime
            .apply_tray_command(&TrayCommand::Refresh)
            .await
            .expect("apply refresh command");

        assert!(runtime.last_heartbeat_attempt_unix.is_none());
        assert!(runtime
            .client
            .fetch_ztna_bookmarks()
            .await
            .expect("fetch cached bookmarks")
            .is_none());
    }

    #[tokio::test]
    async fn write_tray_bookmark_state_preserves_existing_cache_when_payload_missing() {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let tray_dir = std::env::temp_dir().join("eguard-agent-tray-sync-bookmarks-preserve");
        let _ = fs::remove_dir_all(&tray_dir);
        std::env::set_var("EGUARD_TRAY_DATA_DIR", &tray_dir);

        let cfg = AgentConfig::default();
        let mut runtime = AgentRuntime::new(cfg).expect("runtime");
        let initial = BookmarkState {
            version: "v1".to_string(),
            bookmarks: vec![super::BookmarkEntry {
                app_id: "app-1".to_string(),
                name: "Prod SSH".to_string(),
                icon: Some("terminal".to_string()),
                app_type: "ssh".to_string(),
                description: Some("Production jump host".to_string()),
                health_status: "healthy".to_string(),
                launch_uri: "eguard-ztna://launch?app_id=app-1&app_type=ssh&target=host"
                    .to_string(),
                launcher_supported: true,
                target_host: Some("host".to_string()),
                target_port: Some(22),
                display_hint: None,
                user_hint: Some("admin".to_string()),
                credentials: Vec::new(),
                policy_decision: None,
                policy_reason: None,
            }],
        };
        super::write_json(&bookmark_state_path().expect("bookmark path"), &initial)
            .expect("write initial state");

        runtime
            .write_tray_bookmark_state()
            .await
            .expect("write bookmark state");

        let state: BookmarkState =
            read_json_or_default(&bookmark_state_path().expect("bookmark path"))
                .expect("read bookmark state");
        assert_eq!(state.version, "v1");
        assert_eq!(state.bookmarks.len(), 1);
        assert_eq!(state.bookmarks[0].app_id, "app-1");
    }

    #[tokio::test]
    async fn write_tray_bookmark_state_preserves_existing_cache_during_refresh_when_payload_missing(
    ) {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let tray_dir =
            std::env::temp_dir().join("eguard-agent-tray-sync-bookmarks-preserve-refresh");
        let _ = fs::remove_dir_all(&tray_dir);
        std::env::set_var("EGUARD_TRAY_DATA_DIR", &tray_dir);

        let cfg = AgentConfig::default();
        let mut runtime = AgentRuntime::new(cfg).expect("runtime");
        runtime.tray_bookmark_refresh_pending = true;
        let initial = BookmarkState {
            version: "v1".to_string(),
            bookmarks: vec![super::BookmarkEntry {
                app_id: "app-1".to_string(),
                name: "Prod SSH".to_string(),
                icon: Some("terminal".to_string()),
                app_type: "ssh".to_string(),
                description: Some("Production jump host".to_string()),
                health_status: "healthy".to_string(),
                launch_uri: "eguard-ztna://launch?app_id=app-1&app_type=ssh&target=host"
                    .to_string(),
                launcher_supported: true,
                target_host: Some("host".to_string()),
                target_port: Some(22),
                display_hint: None,
                user_hint: Some("admin".to_string()),
                credentials: Vec::new(),
                policy_decision: None,
                policy_reason: None,
            }],
        };
        super::write_json(&bookmark_state_path().expect("bookmark path"), &initial)
            .expect("write initial state");

        runtime
            .write_tray_bookmark_state()
            .await
            .expect("write bookmark state");

        let state: BookmarkState =
            read_json_or_default(&bookmark_state_path().expect("bookmark path"))
                .expect("read bookmark state");
        assert_eq!(state.version, "v1");
        assert_eq!(state.bookmarks.len(), 1);
        assert_eq!(state.bookmarks[0].app_id, "app-1");
        assert!(runtime.tray_bookmark_refresh_pending);
    }

    #[tokio::test]
    async fn sync_tray_state_open_app_queues_target_without_stopping_others() {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let tray_dir = std::env::temp_dir().join("eguard-agent-tray-sync-open-app");
        let _ = fs::remove_dir_all(&tray_dir);
        std::env::set_var("EGUARD_TRAY_DATA_DIR", &tray_dir);

        let mut runtime = AgentRuntime::new(AgentConfig::default()).expect("runtime");
        install_test_session(&mut runtime, "ssh-prod", "s-ssh", "10.2.0.1", true).await;

        let queue = TrayCommandQueue {
            commands: vec![super::QueuedTrayCommand {
                id: "cmd-open-app".to_string(),
                created_at_unix: 1,
                command: TrayCommand::OpenApp {
                    app_id: "rdp-prod".to_string(),
                    forward_host: Some(" rdp.internal ".to_string()),
                    forward_port: Some(3389),
                },
            }],
        };
        super::write_json(&command_queue_path().expect("queue path"), &queue).expect("write queue");

        runtime
            .sync_tray_state(1_700_000_200)
            .await
            .expect("sync tray state");

        let pending = runtime
            .ztna_sessions
            .target("rdp-prod")
            .expect("queued target");
        assert_eq!(pending.target.host.as_deref(), Some("rdp.internal"));
        assert_eq!(pending.target.port, Some(3389));
        assert!(
            pending.last_request_unix.is_none(),
            "requested on the next tick"
        );
        assert_eq!(
            runtime
                .ztna_sessions
                .session("ssh-prod")
                .unwrap()
                .session_id,
            "s-ssh"
        );
    }

    async fn install_test_session(
        runtime: &mut AgentRuntime,
        app_id: &str,
        session_id: &str,
        service_ip: &str,
        with_forward: bool,
    ) {
        use crate::lifecycle::ztna_sessions::{ActiveZtnaSession, ForwardTarget};
        let grant: ztna::TunnelGrant = serde_json::from_value(serde_json::json!({
            "session_id": session_id, "server_wg_public_key": "gw", "server_endpoint": "gw:51820",
            "tunnel_ip": "100.64.0.2", "service_ip": service_ip,
            "allowed_ips": [format!("{service_ip}/32")], "ttl_seconds": 1800, "transport": "wireguard"
        }))
        .expect("grant");
        let forward = if with_forward {
            Some(start_test_forward().await)
        } else {
            None
        };
        let target = ForwardTarget {
            host: Some("svc".into()),
            port: Some(22),
        };
        let agent_id = runtime.config.agent_id.clone();
        let session = ActiveZtnaSession::new(grant, target, forward, 1_700_000_000);
        runtime
            .ztna_sessions
            .upsert(&agent_id, app_id, session)
            .map_err(|(err, _)| err)
            .expect("install session");
    }

    fn guac_launch(session_id: &str, app_id: &str) -> BastionLaunchEntry {
        BastionLaunchEntry {
            session_id: session_id.to_string(),
            app_id: app_id.to_string(),
            mode: "rdp_guac_browser".to_string(),
            target: "10.10.10.10".to_string(),
            started_at_unix: 1_700_000_000,
        }
    }

    fn write_bastion_launches(entries: Vec<BastionLaunchEntry>) {
        write_json(
            &bastion_launch_state_path().expect("path"),
            &BastionLaunchState { entries },
        )
        .expect("write bastion launches");
    }

    fn remaining_bastion_launches() -> Vec<String> {
        read_json_or_default::<BastionLaunchState>(&bastion_launch_state_path().expect("path"))
            .expect("read")
            .entries
            .into_iter()
            .map(|e| e.session_id)
            .collect()
    }

    /// Minimal HTTP/1.1 server: records every request line, answers 200 `{}`.
    async fn start_recording_http_server() -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake controller");
        let addr = listener.local_addr().expect("addr");
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let log = log.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]).to_string();
                    if let Some(line) = request.lines().next() {
                        log.lock().unwrap().push(line.to_string());
                    }
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                        )
                        .await;
                });
            }
        });
        (format!("http://{addr}"), seen)
    }

    fn delete_requests(seen: &std::sync::Mutex<Vec<String>>) -> Vec<String> {
        seen.lock()
            .unwrap()
            .iter()
            .filter(|line| line.starts_with("DELETE "))
            .cloned()
            .collect()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn disconnect_guac_session_deletes_bastion_session_once_and_forgets_it() {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let tray_dir = std::env::temp_dir().join("eguard-agent-tray-guac-disconnect");
        let _ = fs::remove_dir_all(&tray_dir);
        std::env::set_var("EGUARD_TRAY_DATA_DIR", &tray_dir);
        agent_api::test_support::store_with(&tray_dir, "agent-1", "token-1");
        let (base_url, seen) = start_recording_http_server().await;

        let mut cfg = AgentConfig::default();
        cfg.ztna_enabled = true;
        cfg.ztna_controller_base_url = base_url;
        let mut runtime = AgentRuntime::new(cfg).expect("runtime");
        write_bastion_launches(vec![
            guac_launch("s-guac", "rdp-app"),
            guac_launch("s-other", "rdp-other"),
        ]);

        runtime
            .apply_tray_command(&TrayCommand::Disconnect {
                session_id: "s-guac".into(),
            })
            .await
            .expect("disconnect");

        assert_eq!(
            delete_requests(&seen),
            vec!["DELETE /api/v1/agent/ztna/bastion-sessions/s-guac HTTP/1.1".to_string()]
        );
        assert!(
            !seen.lock().unwrap().iter().any(|l| l.contains("/tunnel/release")),
            "guac sessions are not tunnel grants: {:?}",
            seen.lock().unwrap()
        );
        assert_eq!(remaining_bastion_launches(), vec!["s-other".to_string()]);

        // Second disconnect of the same id: nothing recorded, no second DELETE.
        runtime
            .apply_tray_command(&TrayCommand::Disconnect {
                session_id: "s-guac".into(),
            })
            .await
            .expect("disconnect again");
        assert_eq!(delete_requests(&seen).len(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn close_app_and_disconnect_all_release_guac_sessions() {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let tray_dir = std::env::temp_dir().join("eguard-agent-tray-guac-close-app");
        let _ = fs::remove_dir_all(&tray_dir);
        std::env::set_var("EGUARD_TRAY_DATA_DIR", &tray_dir);
        agent_api::test_support::store_with(&tray_dir, "agent-1", "token-1");
        let (base_url, seen) = start_recording_http_server().await;

        let mut cfg = AgentConfig::default();
        cfg.ztna_enabled = true;
        cfg.ztna_controller_base_url = base_url;
        let mut runtime = AgentRuntime::new(cfg).expect("runtime");
        write_bastion_launches(vec![
            guac_launch("s-a", "rdp-a"),
            guac_launch("s-b", "rdp-b"),
            guac_launch("s-c", "rdp-c"),
        ]);

        runtime
            .apply_tray_command(&TrayCommand::CloseApp {
                app_id: "rdp-a".into(),
            })
            .await
            .expect("close app");
        assert_eq!(
            delete_requests(&seen),
            vec!["DELETE /api/v1/agent/ztna/bastion-sessions/s-a HTTP/1.1".to_string()]
        );
        assert_eq!(
            remaining_bastion_launches(),
            vec!["s-b".to_string(), "s-c".to_string()]
        );

        runtime
            .apply_tray_command(&TrayCommand::DisconnectAll)
            .await
            .expect("disconnect all");
        let mut deletes = delete_requests(&seen);
        deletes.sort();
        assert_eq!(
            deletes,
            vec![
                "DELETE /api/v1/agent/ztna/bastion-sessions/s-a HTTP/1.1".to_string(),
                "DELETE /api/v1/agent/ztna/bastion-sessions/s-b HTTP/1.1".to_string(),
                "DELETE /api/v1/agent/ztna/bastion-sessions/s-c HTTP/1.1".to_string(),
            ]
        );
        assert!(remaining_bastion_launches().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn guac_session_is_forgotten_even_when_controller_delete_fails() {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let tray_dir = std::env::temp_dir().join("eguard-agent-tray-guac-delete-fails");
        let _ = fs::remove_dir_all(&tray_dir);
        std::env::set_var("EGUARD_TRAY_DATA_DIR", &tray_dir);

        let mut cfg = AgentConfig::default();
        cfg.ztna_enabled = true;
        cfg.ztna_controller_base_url = "http://127.0.0.1:9".to_string();
        let mut runtime = AgentRuntime::new(cfg).expect("runtime");
        write_bastion_launches(vec![guac_launch("s-guac", "rdp-app")]);

        runtime
            .apply_tray_command(&TrayCommand::Disconnect {
                session_id: "s-guac".into(),
            })
            .await
            .expect("disconnect must not fail on controller error");
        assert!(remaining_bastion_launches().is_empty());
    }

    #[tokio::test]
    async fn tray_session_cache_lists_guac_sessions() {
        let _guard = shared_env_var_lock().lock().expect("env lock");
        let tray_dir = std::env::temp_dir().join("eguard-agent-tray-guac-cache");
        let _ = fs::remove_dir_all(&tray_dir);
        std::env::set_var("EGUARD_TRAY_DATA_DIR", &tray_dir);

        let mut cfg = AgentConfig::default();
        cfg.ztna_enabled = true;
        cfg.ztna_controller_base_url = "http://127.0.0.1:9".to_string();
        let mut runtime = AgentRuntime::new(cfg).expect("runtime");
        install_test_session(&mut runtime, "ssh-prod", "s-ssh", "10.2.0.1", false).await;
        write_bastion_launches(vec![guac_launch("s-guac", "rdp-app")]);

        runtime
            .write_tray_session_state(1_700_000_100)
            .await
            .expect("write sessions");
        let state: SessionState =
            read_json_or_default(&session_state_path().expect("session path")).expect("read");
        let guac = state
            .sessions
            .iter()
            .find(|s| s.session_id == "s-guac")
            .expect("guac session listed");
        assert_eq!(guac.app_id, "rdp-app");
        assert_eq!(guac.transport, "bastion-rdp_guac_browser");
        assert_eq!(guac.status, "active");
        assert_eq!(guac.started_at, Some(1_700_000_000));
        assert!(guac.local_url.is_none());
        assert!(state.sessions.iter().any(|s| s.session_id == "s-ssh"));
    }

    async fn start_test_forward() -> ztna::LocalForwardHandle {
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream listener");
        let upstream_addr = upstream.local_addr().expect("upstream local addr");
        let _upstream_task = tokio::spawn(async move {
            let _listener = upstream;
            std::future::pending::<()>().await;
        });

        LocalForwardManager
            .start(
                "127.0.0.1:0".parse().expect("listen addr"),
                upstream_addr.to_string(),
            )
            .await
            .expect("start local forward")
    }
}
