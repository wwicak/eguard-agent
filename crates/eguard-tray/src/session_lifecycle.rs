//! Pure decisions about PAM launch / ZTNA session lifetime. No I/O here, so the
//! rules can be unit tested on any platform.
use std::path::Path;
use std::time::Duration;

use crate::state::{PamLaunchEntry, SessionEntry};

/// The session cache is considered fresh for this long; the slower WireGuard
/// probe is only a fallback when the agent has stopped publishing sessions.
pub const SESSION_CACHE_FRESH_FOR: Duration = Duration::from_secs(60);

/// Executable stems the tray launches itself (PuTTY, OpenSSH, RDP, VNC).
const KNOWN_CLIENT_STEMS: &[&str] = &["ssh", "putty", "mstsc", "vncviewer", "tvnviewer"];

const PAM_SESSION_PREFIX: &str = "pam-";

/// Session id shown for a local PAM launch (`pam-<checkout_id>`).
pub fn pam_session_id(checkout_id: i64) -> String {
    format!("{PAM_SESSION_PREFIX}{checkout_id}")
}

/// Checkout id encoded in a `pam-<checkout_id>` session id.
pub fn parse_pam_session_id(session_id: &str) -> Option<i64> {
    session_id
        .trim()
        .strip_prefix(PAM_SESSION_PREFIX)
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|value| *value > 0)
}

/// "Pending approval" is not a failure: the launch resumes after approval and
/// the tunnel must stay requested.
pub fn is_pending_approval_error(message: &str) -> bool {
    message.to_ascii_lowercase().contains("pending approval")
}

/// What a Disconnect click on one session row has to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisconnectPlan {
    /// Application whose tunnel is closed with `CloseApp`, when resolvable.
    pub app_id: Option<String>,
    /// Local PAM launches to clean up (kill client, check credential in).
    pub checkout_ids: Vec<i64>,
    /// Legacy `Disconnect{session_id}` when the application is unknown.
    pub fallback_session_id: Option<String>,
}

pub fn plan_disconnect(
    session_id: &str,
    sessions: &[SessionEntry],
    pam_launches: &[PamLaunchEntry],
) -> DisconnectPlan {
    let session_id = session_id.trim();
    let pam_checkout = parse_pam_session_id(session_id);
    let app_id = match pam_checkout {
        Some(checkout_id) => pam_launches
            .iter()
            .find(|entry| entry.checkout_id == checkout_id)
            .map(|entry| entry.app_id.clone()),
        None if session_id.is_empty() => None,
        None => sessions
            .iter()
            .find(|session| session.session_id == session_id)
            .map(|session| session.app_id.clone()),
    }
    .filter(|app_id| !app_id.trim().is_empty());

    match app_id {
        Some(app_id) => DisconnectPlan {
            checkout_ids: pam_launches
                .iter()
                .filter(|entry| entry.app_id == app_id)
                .map(|entry| entry.checkout_id)
                .collect(),
            app_id: Some(app_id),
            fallback_session_id: None,
        },
        None => DisconnectPlan {
            app_id: None,
            checkout_ids: pam_checkout.into_iter().collect(),
            fallback_session_id: (pam_checkout.is_none() && !session_id.is_empty())
                .then(|| session_id.to_string()),
        },
    }
}

/// Live state of a recorded launch's process, as probed by the OS layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessProbe {
    Exited,
    /// Running, or liveness could not be determined (treated as alive).
    Running,
}

/// Recorded launches whose client process has exited. Entries without a PID
/// are never pruned here: there is nothing to observe.
pub fn dead_launches<F>(entries: &[PamLaunchEntry], mut probe: F) -> Vec<PamLaunchEntry>
where
    F: FnMut(&PamLaunchEntry) -> ProcessProbe,
{
    entries
        .iter()
        .filter(|entry| entry.process_id.is_some() && probe(entry) == ProcessProbe::Exited)
        .cloned()
        .collect()
}

/// Whether the tunnel of `app_id` is still used by another live PAM launch.
pub fn app_has_other_live_launch<F>(
    entries: &[PamLaunchEntry],
    app_id: &str,
    excluded_checkout_ids: &[i64],
    mut probe: F,
) -> bool
where
    F: FnMut(&PamLaunchEntry) -> ProcessProbe,
{
    entries.iter().any(|entry| {
        entry.app_id == app_id
            && !excluded_checkout_ids.contains(&entry.checkout_id)
            && (entry.process_id.is_none() || probe(entry) == ProcessProbe::Running)
    })
}

fn file_stem_lower(path: &str) -> Option<String> {
    // Accept both separators so Windows paths behave the same on every host.
    let name = path.trim().trim_matches('"').rsplit(['\\', '/']).next()?;
    let stem = Path::new(name).file_stem()?.to_str()?.trim();
    (!stem.is_empty()).then(|| stem.to_ascii_lowercase())
}

/// A PID may only be killed when its image is a client this tray launches;
/// otherwise a recycled PID could take down an unrelated process.
pub fn may_terminate_image(image_path: Option<&str>, recorded_client_exe: Option<&str>) -> bool {
    let Some(stem) = image_path.and_then(file_stem_lower) else {
        return false;
    };
    KNOWN_CLIENT_STEMS.contains(&stem.as_str())
        || recorded_client_exe
            .and_then(file_stem_lower)
            .is_some_and(|custom| custom == stem)
}

/// WireGuard probing is a fallback for a missing or stale session cache only.
pub fn wireguard_fallback_allowed(session_cache_age: Option<Duration>) -> bool {
    session_cache_age.is_none_or(|age| age > SESSION_CACHE_FRESH_FOR)
}

#[cfg(test)]
#[path = "session_lifecycle_tests.rs"]
mod tests;
