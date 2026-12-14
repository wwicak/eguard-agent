//! Pure state machine for concurrent ZTNA sessions.
//!
//! The agent keeps one WireGuard interface (`eguard-ztna`) whose peers and
//! allowed-IPs are the union of every active grant. This module owns:
//! * the desired targets the user asked for (`targets`, waiting for a grant),
//! * the active sessions keyed by `app_id`,
//! * the tunnel backend seam, which always receives the *complete* desired grant
//!   set (never a per-app delta), so the interface is rebuilt atomically.
//!
//! All network I/O (controller requests/releases, local forward listeners) lives
//! in `ztna_tunnel.rs`; this module never awaits, which keeps it unit-testable
//! with a fake backend.

use std::collections::BTreeMap;

use anyhow::Result;
use ztna::{LocalForwardHandle, TunnelGrant};

/// Applies the complete set of active grants to the system tunnel.
/// An empty slice means "remove the tunnel".
pub(super) trait TunnelBackend: Send {
    fn apply(&mut self, agent_id: &str, grants: &[TunnelGrant]) -> Result<()>;
}

/// Where the local TCP forwarder should send traffic (None for direct routes).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct ForwardTarget {
    pub host: Option<String>,
    pub port: Option<u16>,
}

/// An app the user asked to open that does not (yet) hold a usable grant.
#[derive(Debug, Clone)]
pub(super) struct PendingTarget {
    pub target: ForwardTarget,
    pub last_request_unix: Option<i64>,
}

pub(super) struct ActiveZtnaSession {
    pub session_id: String,
    pub grant: TunnelGrant,
    pub target: ForwardTarget,
    pub forward: Option<LocalForwardHandle>,
    pub started_at: i64,
    pub last_activity: i64,
    /// When the current grant was issued (start or last renewal).
    pub granted_at: i64,
    pub renewal_attempt_at: Option<i64>,
}

impl ActiveZtnaSession {
    pub fn new(
        grant: TunnelGrant,
        target: ForwardTarget,
        forward: Option<LocalForwardHandle>,
        now: i64,
    ) -> Self {
        Self {
            session_id: grant.session_id.clone(),
            grant,
            target,
            forward,
            started_at: now,
            last_activity: now,
            granted_at: now,
            renewal_attempt_at: None,
        }
    }

    /// `ttl_seconds <= 0` means the controller did not bound the grant: never
    /// renew or expire it locally (pre-multi-session behaviour).
    fn ttl(&self) -> Option<i64> {
        (self.grant.ttl_seconds > 0).then(|| i64::from(self.grant.ttl_seconds))
    }

    /// Renew at 80 % of the grant TTL so a slow controller still has headroom.
    pub fn renewal_due(&self, now: i64) -> bool {
        self.ttl()
            .is_some_and(|ttl| now.saturating_sub(self.granted_at) >= (ttl * 4 / 5).max(1))
    }

    pub fn expired(&self, now: i64) -> bool {
        self.ttl()
            .is_some_and(|ttl| now.saturating_sub(self.granted_at) >= ttl)
    }

    /// Only forwarded sessions have observable activity; direct-route traffic
    /// bypasses the forwarder, so those are never idle-closed (as before).
    pub fn idle(&self, now: i64, timeout_secs: u64) -> bool {
        let Some(forward) = self.forward.as_ref() else {
            return false;
        };
        if timeout_secs == 0 || forward.active_connections() > 0 {
            return false;
        }
        let last = forward.last_activity_unix().max(self.last_activity);
        last > 0 && now.saturating_sub(last) >= timeout_secs as i64
    }

    pub fn last_activity_unix(&self) -> i64 {
        self.forward
            .as_ref()
            .map(|f| f.last_activity_unix())
            .unwrap_or(0)
            .max(self.last_activity)
    }

    pub fn active_connections(&self) -> Option<usize> {
        self.forward.as_ref().map(|f| f.active_connections())
    }
}

pub(super) struct ZtnaSessionTable {
    targets: BTreeMap<String, PendingTarget>,
    sessions: BTreeMap<String, ActiveZtnaSession>,
    backend: Box<dyn TunnelBackend>,
    /// Fingerprint of the last grant set the backend accepted. Renewals that do
    /// not change routes/peers skip the (disruptive) tunnel re-install.
    applied: Option<String>,
}

impl ZtnaSessionTable {
    pub fn new(backend: Box<dyn TunnelBackend>) -> Self {
        Self {
            targets: BTreeMap::new(),
            sessions: BTreeMap::new(),
            backend,
            applied: None,
        }
    }

    pub fn sessions(&self) -> impl Iterator<Item = (&String, &ActiveZtnaSession)> {
        self.sessions.iter()
    }

    pub fn session(&self, app_id: &str) -> Option<&ActiveZtnaSession> {
        self.sessions.get(app_id)
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    pub fn app_for_session(&self, session_id: &str) -> Option<String> {
        self.sessions
            .iter()
            .find(|(_, s)| s.session_id == session_id)
            .map(|(app, _)| app.clone())
    }

    #[cfg(test)]
    pub fn target(&self, app_id: &str) -> Option<&PendingTarget> {
        self.targets.get(app_id)
    }

    /// Record that the user wants `app_id` connected to `target`.
    /// Returns false when that exact session is already active (duplicate open).
    pub fn request_open(&mut self, app_id: &str, target: ForwardTarget) -> bool {
        if self
            .sessions
            .get(app_id)
            .is_some_and(|session| session.target == target)
        {
            self.targets.remove(app_id);
            return false;
        }
        self.targets.insert(
            app_id.to_string(),
            PendingTarget {
                target,
                last_request_unix: None,
            },
        );
        true
    }

    /// Pending targets whose request backoff elapsed; marks them as requested.
    pub fn take_due_targets(
        &mut self,
        now: i64,
        interval_secs: i64,
    ) -> Vec<(String, ForwardTarget)> {
        let mut due = Vec::new();
        for (app, pending) in &mut self.targets {
            if super::interval_due(pending.last_request_unix, now, interval_secs) {
                pending.last_request_unix = Some(now);
                due.push((app.clone(), pending.target.clone()));
            }
        }
        due
    }

    /// Stop wanting `app_id` without touching an active session (bastion apps
    /// are launched by the tray through the server broker, not the tunnel).
    pub fn forget_target(&mut self, app_id: &str) {
        self.targets.remove(app_id);
    }

    /// Keep wanting `app_id` but wait one request interval before asking again
    /// (legacy single-session semantics after idle teardown / transport toggle).
    pub fn requeue(&mut self, app_id: &str, target: ForwardTarget, now: i64) {
        self.targets.insert(
            app_id.to_string(),
            PendingTarget {
                target,
                last_request_unix: Some(now),
            },
        );
    }

    /// Apps whose grant should be renewed now; marks the attempt for backoff.
    pub fn take_due_renewals(
        &mut self,
        now: i64,
        interval_secs: i64,
    ) -> Vec<(String, ForwardTarget)> {
        let mut due = Vec::new();
        for (app, session) in &mut self.sessions {
            if self.targets.contains_key(app) {
                continue; // a re-open is already pending and will refresh it
            }
            if session.renewal_due(now)
                && super::interval_due(session.renewal_attempt_at, now, interval_secs)
            {
                session.renewal_attempt_at = Some(now);
                due.push((app.clone(), session.target.clone()));
            }
        }
        due
    }

    pub fn expired_apps(&self, now: i64) -> Vec<String> {
        self.sessions
            .iter()
            .filter(|(_, s)| s.expired(now))
            .map(|(app, _)| app.clone())
            .collect()
    }

    pub fn idle_apps(&self, now: i64, timeout_secs: u64) -> Vec<String> {
        self.sessions
            .iter()
            .filter(|(_, s)| s.idle(now, timeout_secs))
            .map(|(app, _)| app.clone())
            .collect()
    }

    /// Whether a new session for `app_id` may reuse the current listener
    /// (renewal of the same target via the same service IP).
    pub fn can_reuse_forward(
        &self,
        app_id: &str,
        target: &ForwardTarget,
        grant: &TunnelGrant,
    ) -> bool {
        self.sessions.get(app_id).is_some_and(|s| {
            s.forward.is_some() && &s.target == target && s.grant.service_ip == grant.service_ip
        })
    }

    /// Install (or replace) the session for `app_id`. The tunnel is applied with
    /// the merged grant set *before* state changes, so a backend failure leaves
    /// every other session untouched and hands the new session back to the
    /// caller for cleanup. On success returns the replaced session, minus the
    /// listener when it was inherited by the new session.
    pub fn upsert(
        &mut self,
        agent_id: &str,
        app_id: &str,
        mut session: ActiveZtnaSession,
    ) -> std::result::Result<Option<ActiveZtnaSession>, (anyhow::Error, ActiveZtnaSession)> {
        let grants = self.grants_with(Some((app_id, &session.grant)));
        if let Err(err) = self.apply(agent_id, &grants) {
            return Err((err, session));
        }
        self.targets.remove(app_id);
        let mut old = self.sessions.remove(app_id);
        if let Some(old) = old.as_mut() {
            session.started_at = old.started_at;
            session.last_activity = session.last_activity.max(old.last_activity_unix());
            if session.forward.is_none()
                && old.target == session.target
                && old.grant.service_ip == session.grant.service_ip
            {
                session.forward = old.forward.take();
            }
        }
        self.sessions.insert(app_id.to_string(), session);
        Ok(old)
    }

    /// Remove one session and shrink the tunnel to the remaining grants. The
    /// session is removed even if the backend fails: the grant is released by
    /// the caller, so the gateway stops honouring it regardless.
    pub fn remove(
        &mut self,
        agent_id: &str,
        app_id: &str,
    ) -> (Option<ActiveZtnaSession>, Result<()>) {
        self.targets.remove(app_id);
        let Some(session) = self.sessions.remove(app_id) else {
            return (None, Ok(()));
        };
        let grants = self.grants_with(None);
        let applied = self.apply(agent_id, &grants);
        (Some(session), applied)
    }

    /// Remove everything; optionally keep the targets for a later reconnect.
    pub fn clear(
        &mut self,
        agent_id: &str,
        keep_targets_from: Option<i64>,
    ) -> (Vec<ActiveZtnaSession>, Result<()>) {
        let drained = std::mem::take(&mut self.sessions);
        match keep_targets_from {
            Some(now) => {
                for (app, session) in &drained {
                    self.targets.entry(app.clone()).or_insert(PendingTarget {
                        target: session.target.clone(),
                        last_request_unix: Some(now),
                    });
                }
            }
            None => self.targets.clear(),
        }
        // Always remove, even when nothing is tracked: the service may survive
        // an agent crash and must not outlive the agent's view of the sessions.
        self.applied = None;
        let applied = self.backend.apply(agent_id, &[]);
        if applied.is_ok() {
            self.applied = Some(String::new());
        }
        (drained.into_values().collect(), applied)
    }

    /// Re-apply the current set (used to roll back after a failed activation).
    pub fn reconcile(&mut self, agent_id: &str) -> Result<()> {
        let grants = self.grants_with(None);
        self.apply(agent_id, &grants)
    }

    fn grants_with(&self, replacement: Option<(&str, &TunnelGrant)>) -> Vec<TunnelGrant> {
        let mut grants: Vec<TunnelGrant> = self
            .sessions
            .iter()
            .filter(|(app, _)| replacement.map(|(r, _)| r) != Some(app.as_str()))
            .map(|(_, s)| s.grant.clone())
            .collect();
        if let Some((_, grant)) = replacement {
            grants.push(grant.clone());
        }
        grants.sort_by(|a, b| a.session_id.cmp(&b.session_id));
        grants
    }

    fn apply(&mut self, agent_id: &str, grants: &[TunnelGrant]) -> Result<()> {
        let fingerprint = tunnel_fingerprint(grants);
        if self.applied.as_deref() == Some(fingerprint.as_str()) {
            return Ok(());
        }
        // Unknown state after a failure: force the next apply.
        self.applied = None;
        self.backend.apply(agent_id, grants)?;
        self.applied = Some(fingerprint);
        Ok(())
    }
}

/// Everything that ends up in the rendered WireGuard config (session ids and
/// TTLs do not), so a renewal that keeps routes/peers is a no-op for the tunnel.
fn tunnel_fingerprint(grants: &[TunnelGrant]) -> String {
    let mut parts: Vec<String> = grants
        .iter()
        .map(|g| {
            let mut ips: Vec<&str> = g.allowed_ips.iter().map(|s| s.trim()).collect();
            ips.sort_unstable();
            ips.dedup();
            format!(
                "{}|{}|{}|{}",
                g.tunnel_ip.trim(),
                g.server_wg_public_key.trim(),
                g.server_endpoint.trim(),
                ips.join(",")
            )
        })
        .collect();
    parts.sort_unstable();
    parts.dedup();
    parts.join(";")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct FakeState {
        grants: Vec<TunnelGrant>,
        applies: usize,
        fail: bool,
    }

    #[derive(Clone, Default)]
    struct FakeTunnel(Arc<Mutex<FakeState>>);

    impl FakeTunnel {
        fn routes(&self) -> Vec<String> {
            let mut ips: Vec<String> = self
                .0
                .lock()
                .unwrap()
                .grants
                .iter()
                .flat_map(|g| g.allowed_ips.clone())
                .collect();
            ips.sort();
            ips
        }
        fn applies(&self) -> usize {
            self.0.lock().unwrap().applies
        }
        fn set_fail(&self, fail: bool) {
            self.0.lock().unwrap().fail = fail;
        }
    }

    impl TunnelBackend for FakeTunnel {
        fn apply(&mut self, _agent_id: &str, grants: &[TunnelGrant]) -> Result<()> {
            let mut state = self.0.lock().unwrap();
            anyhow::ensure!(!state.fail, "injected backend failure");
            state.grants = grants.to_vec();
            state.applies += 1;
            Ok(())
        }
    }

    fn grant(id: &str, route: &str, ttl: i32) -> TunnelGrant {
        serde_json::from_value(serde_json::json!({
            "session_id": id, "server_wg_public_key": "gw", "server_endpoint": "gw:51820",
            "tunnel_ip": "100.64.0.2", "service_ip": route.trim_end_matches("/32"),
            "allowed_ips": [route], "ttl_seconds": ttl, "transport": "wireguard"
        }))
        .unwrap()
    }

    fn target(port: u16) -> ForwardTarget {
        ForwardTarget {
            host: Some("svc".into()),
            port: Some(port),
        }
    }

    fn table() -> (ZtnaSessionTable, FakeTunnel) {
        let fake = FakeTunnel::default();
        (ZtnaSessionTable::new(Box::new(fake.clone())), fake)
    }

    fn open(t: &mut ZtnaSessionTable, app: &str, g: TunnelGrant, port: u16, now: i64) {
        t.upsert(
            "agent",
            app,
            ActiveZtnaSession::new(g, target(port), None, now),
        )
        .map_err(|(e, _)| e)
        .unwrap();
    }

    #[test]
    fn two_apps_use_union_of_allowed_ips() {
        let (mut t, fake) = table();
        open(&mut t, "app-a", grant("a1", "10.1.0.1/32", 100), 22, 0);
        open(&mut t, "app-b", grant("b1", "10.2.0.1/32", 100), 3389, 5);
        assert_eq!(fake.routes(), vec!["10.1.0.1/32", "10.2.0.1/32"]);
        assert_eq!(t.sessions().count(), 2);
    }

    #[test]
    fn disconnect_one_keeps_the_other() {
        let (mut t, fake) = table();
        open(&mut t, "app-a", grant("a1", "10.1.0.1/32", 100), 22, 0);
        open(&mut t, "app-b", grant("b1", "10.2.0.1/32", 100), 3389, 5);
        let app = t.app_for_session("a1").unwrap();
        let (removed, applied) = t.remove("agent", &app);
        applied.unwrap();
        assert_eq!(removed.unwrap().session_id, "a1");
        assert_eq!(fake.routes(), vec!["10.2.0.1/32"]);
        assert_eq!(t.session("app-b").unwrap().session_id, "b1");
        assert!(t.session("app-a").is_none());
    }

    #[test]
    fn disconnect_all_removes_tunnel_and_targets() {
        let (mut t, fake) = table();
        open(&mut t, "app-a", grant("a1", "10.1.0.1/32", 100), 22, 0);
        open(&mut t, "app-b", grant("b1", "10.2.0.1/32", 100), 3389, 5);
        assert!(t.request_open("app-c", target(80)));
        let (drained, applied) = t.clear("agent", None);
        applied.unwrap();
        assert_eq!(drained.len(), 2);
        assert!(t.is_empty());
        assert!(fake.routes().is_empty());
        assert!(t.take_due_targets(10, 30).is_empty());
    }

    #[test]
    fn clear_keeping_targets_requeues_with_backoff() {
        let (mut t, _fake) = table();
        open(&mut t, "app-a", grant("a1", "10.1.0.1/32", 100), 22, 0);
        let _ = t.clear("agent", Some(50));
        assert!(t.take_due_targets(60, 30).is_empty());
        assert_eq!(
            t.take_due_targets(80, 30),
            vec![("app-a".to_string(), target(22))]
        );
    }

    #[test]
    fn ttl_expiry_of_one_session_is_independent() {
        let (mut t, fake) = table();
        open(&mut t, "app-a", grant("a1", "10.1.0.1/32", 100), 22, 0);
        open(&mut t, "app-b", grant("b1", "10.2.0.1/32", 100), 3389, 60);
        assert_eq!(t.expired_apps(99), Vec::<String>::new());
        assert_eq!(t.expired_apps(100), vec!["app-a".to_string()]);
        let (_, applied) = t.remove("agent", "app-a");
        applied.unwrap();
        assert_eq!(fake.routes(), vec!["10.2.0.1/32"]);
        assert!(t.expired_apps(150).is_empty());
        assert_eq!(t.expired_apps(160), vec!["app-b".to_string()]);
    }

    #[test]
    fn renewal_is_per_session_with_backoff_and_preserves_start_time() {
        let (mut t, fake) = table();
        open(&mut t, "app-a", grant("a1", "10.1.0.1/32", 100), 22, 0);
        open(&mut t, "app-b", grant("b1", "10.2.0.1/32", 100), 3389, 40);
        assert!(t.take_due_renewals(79, 30).is_empty());
        assert_eq!(
            t.take_due_renewals(80, 30),
            vec![("app-a".to_string(), target(22))]
        );
        assert!(
            t.take_due_renewals(90, 30).is_empty(),
            "backoff between attempts"
        );

        let applies = fake.applies();
        let old = t
            .upsert(
                "agent",
                "app-a",
                ActiveZtnaSession::new(grant("a2", "10.1.0.1/32", 100), target(22), None, 85),
            )
            .map_err(|(e, _)| e)
            .unwrap()
            .unwrap();
        assert_eq!(old.session_id, "a1");
        assert_eq!(
            fake.applies(),
            applies,
            "unchanged routes must not reinstall the tunnel"
        );
        let renewed = t.session("app-a").unwrap();
        assert_eq!(renewed.session_id, "a2");
        assert_eq!(renewed.started_at, 0);
        assert!(!renewed.expired(100));
        assert_eq!(t.session("app-b").unwrap().session_id, "b1");
    }

    #[test]
    fn requeued_app_waits_one_interval() {
        let (mut t, _fake) = table();
        open(&mut t, "app-a", grant("a1", "10.1.0.1/32", 100), 22, 0);
        let (removed, _) = t.remove("agent", "app-a");
        t.requeue("app-a", removed.unwrap().target, 10);
        assert!(t.take_due_targets(39, 30).is_empty());
        assert_eq!(
            t.take_due_targets(40, 30),
            vec![("app-a".to_string(), target(22))]
        );
    }

    #[test]
    fn non_positive_ttl_never_renews_or_expires() {
        let (mut t, _fake) = table();
        open(&mut t, "app-a", grant("a1", "10.1.0.1/32", 0), 22, 0);
        assert!(t.take_due_renewals(1_000_000, 30).is_empty());
        assert!(t.expired_apps(1_000_000).is_empty());
    }

    #[test]
    fn failed_apply_leaves_existing_sessions_untouched() {
        let (mut t, fake) = table();
        open(&mut t, "app-a", grant("a1", "10.1.0.1/32", 100), 22, 0);
        fake.set_fail(true);
        let err = t
            .upsert(
                "agent",
                "app-b",
                ActiveZtnaSession::new(grant("b1", "10.2.0.1/32", 100), target(80), None, 1),
            )
            .err()
            .expect("backend failure");
        assert_eq!(err.1.session_id, "b1", "session handed back for cleanup");
        assert!(t.session("app-b").is_none());
        assert_eq!(t.session("app-a").unwrap().session_id, "a1");
        fake.set_fail(false);
        t.reconcile("agent").unwrap();
        assert_eq!(fake.routes(), vec!["10.1.0.1/32"]);
    }

    #[test]
    fn duplicate_open_is_ignored_and_retarget_is_queued() {
        let (mut t, _fake) = table();
        open(&mut t, "app-a", grant("a1", "10.1.0.1/32", 100), 22, 0);
        assert!(!t.request_open("app-a", target(22)));
        assert!(t.target("app-a").is_none());
        assert!(t.request_open("app-a", target(2222)));
        assert_eq!(
            t.take_due_targets(5, 30),
            vec![("app-a".to_string(), target(2222))]
        );
        assert!(t.take_due_targets(6, 30).is_empty());
        // The old session stays live until the new grant replaces it.
        assert_eq!(t.session("app-a").unwrap().session_id, "a1");
    }

    #[test]
    fn single_session_lifecycle_matches_legacy_behaviour() {
        let (mut t, fake) = table();
        assert!(t.request_open("app-a", target(22)));
        assert_eq!(t.take_due_targets(0, 30).len(), 1);
        open(&mut t, "app-a", grant("a1", "10.1.0.1/32", 1800), 22, 0);
        assert!(
            t.target("app-a").is_none(),
            "grant consumes the pending target"
        );
        assert_eq!(fake.routes(), vec!["10.1.0.1/32"]);
        let (_, applied) = t.remove("agent", "app-a");
        applied.unwrap();
        assert!(fake.routes().is_empty());
        assert!(t.is_empty());
    }
}
