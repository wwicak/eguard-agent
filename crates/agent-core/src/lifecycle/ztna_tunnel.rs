//! ZTNA runtime I/O: controller requests/releases, local forwards and the
//! system WireGuard backend. Session bookkeeping lives in `ztna_sessions.rs`.
//!
//! All concurrent sessions share one WireGuard interface (`eguard-ztna`)
//! configured with the union of every grant's allowed IPs. On Windows a change
//! to the session set re-installs the tunnel service, which briefly (≈1 s)
//! interrupts traffic of *all* sessions; local forward listeners stay up, so
//! clients only see in-flight TCP streams reset.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Result;
use tracing::{info, warn};
use ztna::{
    resolve_or_create_wireguard_identity, LocalForwardHandle, LocalForwardManager, TunnelGrant,
    TunnelRequest,
};

use super::ztna_sessions::{ActiveZtnaSession, ForwardTarget, TunnelBackend, ZtnaSessionTable};
use super::AgentRuntime;

/// Real backend: renders the merged config into the Windows WireGuard service.
/// Other platforms have no system tunnel integration yet (unchanged behaviour).
pub(super) struct SystemTunnelBackend;

impl TunnelBackend for SystemTunnelBackend {
    fn apply(&mut self, agent_id: &str, grants: &[TunnelGrant]) -> Result<()> {
        #[cfg(target_os = "windows")]
        {
            let dir = resolve_agent_data_dir();
            if grants.is_empty() {
                return ztna::remove_windows_tunnel(&dir);
            }
            let identity = resolve_or_create_wireguard_identity(agent_id, &dir)?;
            ztna::apply_windows_tunnel_grant(&dir, &identity, grants)?;
            info!(
                grant_count = grants.len(),
                "ztna wireguard tunnel applied (service reinstalled)"
            );
        }
        #[cfg(not(target_os = "windows"))]
        let _ = (agent_id, grants);
        Ok(())
    }
}

pub(super) fn new_ztna_session_table() -> ZtnaSessionTable {
    ZtnaSessionTable::new(Box::new(SystemTunnelBackend))
}

impl AgentRuntime {
    pub(super) fn ensure_ztna_wireguard_identity(&mut self) -> Result<()> {
        if !self.config.ztna_enabled {
            return Ok(());
        }
        if self
            .config
            .ztna_agent_wg_public_key
            .as_deref()
            .is_some_and(|key| !key.trim().is_empty())
        {
            return Ok(());
        }
        let identity =
            resolve_or_create_wireguard_identity(&self.config.agent_id, &resolve_agent_data_dir())?;
        info!(backend = %identity.storage_backend, path = ?identity.storage_path, "ztna wireguard identity resolved");
        self.config.ztna_agent_wg_public_key = Some(identity.public_key_b64);
        Ok(())
    }

    /// The configured app (file/env `ztna_app_id`) is the initial target.
    pub(super) fn seed_configured_ztna_app(&mut self) {
        if !self.config.ztna_enabled {
            return;
        }
        if let Some(app) = self
            .config
            .ztna_app_id
            .as_deref()
            .map(str::trim)
            .filter(|a| !a.is_empty())
        {
            let app = app.to_string();
            let (host, port) = (
                self.config.ztna_forward_host.clone(),
                self.config.ztna_forward_port,
            );
            self.request_ztna_app(&app, host, port);
        }
    }

    /// Queue (or refresh) a session for `app_id`; the next tick requests it.
    pub(super) fn request_ztna_app(
        &mut self,
        app_id: &str,
        host: Option<String>,
        port: Option<u16>,
    ) {
        let target = ForwardTarget { host, port };
        if self.ztna_sessions.request_open(app_id, target.clone()) {
            info!(app_id, forward_host = ?target.host, forward_port = ?target.port, "queued ztna open app request");
        } else {
            info!(app_id, forward_host = ?target.host, forward_port = ?target.port, "ignoring duplicate ztna open app request for active session");
        }
    }

    /// Per tick: renew grants near TTL, drop expired ones, request pending apps.
    pub(super) async fn ensure_ztna_tunnel_if_due(&mut self, now: i64) -> Result<()> {
        if !self.config.ztna_enabled || self.ztna_client.is_none() {
            return Ok(());
        }
        let interval = self.config.ztna_request_interval_secs as i64;

        for (app, target) in self.ztna_sessions.take_due_renewals(now, interval.max(1)) {
            info!(app_id = %app, "renewing ztna grant before ttl expiry");
            if let Err(err) = self.activate_ztna_app(&app, target).await {
                warn!(app_id = %app, error = %err, "ztna grant renewal failed; will retry until ttl expiry");
            }
        }
        for app in self.ztna_sessions.expired_apps(now) {
            // Renewal kept failing: drop the stale grant, keep retrying the app.
            if let Some(target) = self.close_ztna_app(&app, "grant ttl expired").await {
                self.ztna_sessions.requeue(&app, target, now);
            }
        }
        for (app, target) in self.ztna_sessions.take_due_targets(now, interval) {
            if let Err(err) = self.activate_ztna_app(&app, target).await {
                warn!(app_id = %app, error = %err, "ztna tunnel request failed");
                // Only a re-enrollment fixes this; asking again every interval
                // would hammer the server. Opening the app again retries.
                if agent_api::is_agent_auth_error(&err) {
                    self.ztna_sessions.forget_target(&app);
                    self.ztna_last_outcome = Some(err.to_string());
                }
            }
        }
        Ok(())
    }

    pub(super) async fn teardown_idle_ztna_session_if_needed(&mut self, now: i64) {
        for app in self
            .ztna_sessions
            .idle_apps(now, self.config.ztna_idle_timeout_secs)
        {
            // Legacy semantics: idle teardown frees the grant and listener but the
            // app stays wanted, so it is re-requested after the request interval.
            if let Some(target) = self.close_ztna_app(&app, "idle timeout reached").await {
                self.ztna_sessions.requeue(&app, target, now);
            }
        }
    }

    /// Request a grant for `app` and install it alongside the other sessions.
    /// Failures leave other sessions untouched and keep any pending target for
    /// a retry after the request interval.
    async fn activate_ztna_app(&mut self, app: &str, target: ForwardTarget) -> Result<()> {
        let Some(client) = self.ztna_client.as_ref() else {
            return Ok(());
        };
        let Some(key) = self
            .config
            .ztna_agent_wg_public_key
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty())
        else {
            return Ok(());
        };
        let request = TunnelRequest {
            agent_id: self.config.agent_id.clone(),
            app_id: app.to_string(),
            agent_wg_public_key: key.to_string(),
            forward_host: target.host.clone(),
            forward_port: target.port,
            preferred_transport: "wireguard".to_string(),
        };
        let decision = client.request_tunnel(&request).await?;
        let Some(grant) = decision.grant else {
            info!(app_id = app, status = %decision.status, "ztna tunnel request not granted");
            return Ok(());
        };

        if grant.connection_mode.trim().eq_ignore_ascii_case("bastion") {
            let bastion_target = bastion_target(&grant);
            info!(app_id = app, session_id = %grant.session_id, bastion_target = %bastion_target, "ztna bastion-mode decision received");
            self.ztna_last_outcome = Some(format!("bastion mode signaled: {bastion_target}"));
            // Bastion apps never get a local tunnel: the tray connects to the
            // server broker itself. Drop the pending target so the request is
            // not repeated every interval, and release the grant so the
            // controller does not keep a phantom "active" session for the tray.
            self.ztna_sessions.forget_target(app);
            self.release_ztna_grant(&grant.session_id).await;
            return Ok(());
        }

        let forward = match self.start_ztna_forward(app, &target, &grant).await {
            Ok(forward) => forward,
            Err(err) => {
                self.release_ztna_grant(&grant.session_id).await;
                self.ztna_last_outcome = Some(format!("local forward failed: {err}"));
                return Err(err);
            }
        };

        let session = ActiveZtnaSession::new(grant, target, forward, now_unix());
        let session_id = session.session_id.clone();
        let transport = session.grant.transport.clone();
        match self
            .ztna_sessions
            .upsert(&self.config.agent_id, app, session)
        {
            Ok(replaced) => {
                if let Some(old) = replaced {
                    if let Some(forward) = old.forward {
                        forward.stop().await;
                    }
                    if old.session_id != session_id {
                        self.release_ztna_grant(&old.session_id).await;
                    }
                }
                let session = self.ztna_sessions.session(app);
                info!(
                    app_id = app,
                    session_id = %session_id,
                    listen = ?session.and_then(|s| s.forward.as_ref()).map(|f| f.listen_addr),
                    active_sessions = self.ztna_sessions.sessions().count(),
                    "ztna session activated"
                );
                self.ztna_last_outcome = Some(format!("connected via {transport}"));
                Ok(())
            }
            Err((err, rejected)) => {
                warn!(app_id = app, session_id = %session_id, error = %err, "failed applying ztna wireguard grant");
                if let Some(forward) = rejected.forward {
                    forward.stop().await;
                }
                if self
                    .ztna_sessions
                    .session(app)
                    .map(|s| s.session_id.as_str())
                    != Some(session_id.as_str())
                {
                    self.release_ztna_grant(&session_id).await;
                }
                if let Err(err) = self.ztna_sessions.reconcile(&self.config.agent_id) {
                    warn!(error = %err, "failed restoring ztna tunnel for remaining sessions");
                }
                self.ztna_last_outcome = Some(format!("wireguard apply failed: {err}"));
                Err(err)
            }
        }
    }

    /// Start a local listener unless the grant is a direct route, the request
    /// has no forward target, or the existing listener can be kept (renewal).
    async fn start_ztna_forward(
        &self,
        app: &str,
        target: &ForwardTarget,
        grant: &TunnelGrant,
    ) -> Result<Option<LocalForwardHandle>> {
        if grant_uses_direct_route(grant)
            || self.ztna_sessions.can_reuse_forward(app, target, grant)
        {
            return Ok(None);
        }
        let (Some(host), Some(port)) = (
            target
                .host
                .as_deref()
                .map(str::trim)
                .filter(|h| !h.is_empty()),
            target.port,
        ) else {
            info!(app_id = app, session_id = %grant.session_id, "ztna tunnel granted without local forward target");
            return Ok(None);
        };
        let mut listen: SocketAddr = self
            .config
            .ztna_local_bind_addr
            .parse()
            .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 0)));
        // A fixed configured port can only serve one app; others get ephemeral ports.
        if self
            .ztna_sessions
            .sessions()
            .any(|(other, s)| other != app && s.forward.is_some())
        {
            listen.set_port(0);
        }
        let upstream = format!("{}:{}", ztna_upstream_host(grant, host), port);
        let handle = LocalForwardManager.start(listen, upstream.clone()).await?;
        info!(app_id = app, session_id = %grant.session_id, listen = %handle.listen_addr, upstream = %upstream, "ztna local forward started");
        Ok(Some(handle))
    }

    /// Disconnect one app: shrink the tunnel, stop its listener, release its grant.
    /// Returns the closed session's forward target.
    pub(super) async fn close_ztna_app(
        &mut self,
        app: &str,
        reason: &str,
    ) -> Option<ForwardTarget> {
        let (removed, applied) = self.ztna_sessions.remove(&self.config.agent_id, app);
        if let Err(err) = applied {
            warn!(app_id = app, error = %err, "failed updating ztna wireguard tunnel after session removal");
        }
        let session = removed?;
        if let Some(forward) = session.forward {
            forward.stop().await;
        }
        self.release_ztna_grant(&session.session_id).await;
        info!(app_id = app, session_id = %session.session_id, reason, remaining_sessions = self.ztna_sessions.sessions().count(), "ztna session stopped");
        self.ztna_last_outcome = Some(reason.to_string());
        Some(session.target)
    }

    /// Tray disconnect by session id. Returns false for unknown sessions.
    pub(super) async fn close_ztna_session_id(&mut self, session_id: &str, reason: &str) -> bool {
        match self.ztna_sessions.app_for_session(session_id) {
            Some(app) => self.close_ztna_app(&app, reason).await.is_some(),
            None => false,
        }
    }

    /// Stop every session and remove the tunnel. With `keep_targets` the apps
    /// are re-requested after the request interval (transport toggles).
    pub(super) async fn stop_all_ztna_sessions(&mut self, reason: &str, keep_targets: bool) {
        let keep = keep_targets.then(now_unix);
        let (drained, applied) = self.ztna_sessions.clear(&self.config.agent_id, keep);
        if let Err(err) = applied {
            warn!(error = %err, "failed removing ztna wireguard tunnel during session stop");
        }
        let count = drained.len();
        for session in drained {
            if let Some(forward) = session.forward {
                forward.stop().await;
            }
            self.release_ztna_grant(&session.session_id).await;
        }
        info!(reason, stopped_sessions = count, "ztna sessions stopped");
        self.ztna_last_outcome = Some(reason.to_string());
    }

    pub(super) async fn release_ztna_grant(&self, session_id: &str) {
        if let Some(client) = self.ztna_client.as_ref() {
            if let Err(err) = client.release_tunnel(session_id).await {
                warn!(session_id, error = %err, "failed to release ztna session");
            }
        }
    }
}

fn bastion_target(grant: &TunnelGrant) -> String {
    grant
        .bastion
        .as_ref()
        .and_then(|b| {
            if !b.web_launch_url.trim().is_empty() {
                Some(b.web_launch_url.clone())
            } else if !b.bastion_host.trim().is_empty() && b.bastion_port > 0 {
                Some(format!("{}:{}", b.bastion_host, b.bastion_port))
            } else {
                None
            }
        })
        .unwrap_or_else(|| "bastion profile".to_string())
}

fn ztna_upstream_host(grant: &TunnelGrant, forward_host: &str) -> String {
    #[cfg(target_os = "windows")]
    if !grant.service_ip.trim().is_empty() {
        return grant.service_ip.clone();
    }
    let _ = grant;
    forward_host.to_string()
}

fn grant_uses_direct_route(grant: &TunnelGrant) -> bool {
    grant.service_ip.trim().is_empty()
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn resolve_agent_data_dir() -> PathBuf {
    if let Ok(raw) = std::env::var("EGUARD_AGENT_DATA_DIR") {
        if !raw.trim().is_empty() {
            return PathBuf::from(raw.trim());
        }
    }
    #[cfg(target_os = "windows")]
    return PathBuf::from(r"C:\ProgramData\eGuard");
    #[cfg(target_os = "macos")]
    return PathBuf::from("/Library/Application Support/eGuard");
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    PathBuf::from("/var/lib/eguard-agent")
}
