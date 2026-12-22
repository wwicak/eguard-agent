//! Desktop notifications for launch outcomes.
//!
//! Windows: a short-lived notification-area icon on a private message-only
//! window shows an NIF_INFO balloon (rendered as a toast on Windows 10/11).
//! This avoids depending on tray-icon's private icon id and works from both
//! the tray process and the manager window process.

use crate::state::TrayPreferences;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastLevel {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toast {
    pub level: ToastLevel,
    pub title: String,
    pub body: String,
}

/// Maps a launch result to the notification the user should see.
pub fn launch_outcome_toast(app_name: &str, outcome: Result<(), &str>) -> Toast {
    let err = match outcome {
        Ok(()) => {
            return Toast {
                level: ToastLevel::Info,
                title: "Session granted".into(),
                body: format!("{app_name} is connected."),
            }
        }
        Err(err) => err,
    };
    let lower = err.to_ascii_lowercase();
    let (level, title) =
        if lower.contains("pending approval") || lower.contains("waiting for approval") {
            (ToastLevel::Info, "Pending approval")
        } else if lower.contains("reinstall eguard") {
            (ToastLevel::Error, "Reinstall required")
        } else if lower.contains("denied")
            || lower.contains("forbidden")
            || lower.contains("not allowed")
        {
            (ToastLevel::Error, "Access denied")
        } else if lower.contains("unreachable")
            || lower.contains("handshake")
            || lower.contains("timed out")
            || lower.contains("timeout")
            || lower.contains("connection refused")
        {
            (ToastLevel::Warning, "Gateway unreachable")
        } else {
            (ToastLevel::Error, "Connection failed")
        };
    Toast {
        level,
        title: title.into(),
        body: format!("{app_name}: {}", truncate(err, 200)),
    }
}

fn truncate(value: &str, max_chars: usize) -> String {
    let mut out: String = value.chars().take(max_chars).collect();
    if value.chars().count() > max_chars {
        out.push('…');
    }
    out
}

pub fn toasts_enabled() -> bool {
    TrayPreferences::load_default()
        .map(|prefs| prefs.general.toast)
        .unwrap_or(true)
}

/// Shows `toast` unless the user disabled notifications. Never blocks.
pub fn notify_toast(toast: Toast) {
    if toasts_enabled() {
        show(toast);
    }
}

/// Like [`notify_toast`], but returns only after the toast was shown. For
/// short-lived processes that would otherwise exit before it appears.
pub fn notify_toast_and_wait(toast: Toast) {
    if toasts_enabled() {
        show_and_wait(&toast);
    }
}

#[cfg(not(target_os = "windows"))]
fn show(toast: Toast) {
    show_and_wait(&toast);
}

#[cfg(not(target_os = "windows"))]
fn show_and_wait(toast: &Toast) {
    tracing::info!(title = %toast.title, body = %toast.body, "toast (no-op on this platform)");
}

#[cfg(target_os = "windows")]
fn show_and_wait(toast: &Toast) {
    unsafe { show_balloon(toast) }
}

#[cfg(target_os = "windows")]
fn show(toast: Toast) {
    let spawned = std::thread::Builder::new()
        .name("eguard-toast".into())
        .spawn(move || show_and_wait(&toast));
    if let Err(err) = spawned {
        tracing::warn!(error = %err, "spawn toast thread failed");
    }
}

#[cfg(target_os = "windows")]
unsafe fn show_balloon(toast: &Toast) {
    use windows::core::w;
    use windows::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_TIP, NIIF_ERROR, NIIF_INFO, NIIF_WARNING,
        NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, LoadIconW, HWND_MESSAGE, IDI_INFORMATION, WINDOW_EX_STYLE,
        WS_OVERLAPPED,
    };

    let Ok(hwnd) = CreateWindowExW(
        WINDOW_EX_STYLE(0),
        w!("STATIC"),
        w!("eGuardToast"),
        WS_OVERLAPPED,
        0,
        0,
        0,
        0,
        HWND_MESSAGE,
        None,
        None,
        None,
    ) else {
        tracing::warn!("create toast window failed");
        return;
    };
    let mut nid = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 0xE6_0A57,
        uFlags: NIF_ICON | NIF_TIP | NIF_INFO,
        hIcon: LoadIconW(None, IDI_INFORMATION).unwrap_or_default(),
        dwInfoFlags: match toast.level {
            ToastLevel::Info => NIIF_INFO,
            ToastLevel::Warning => NIIF_WARNING,
            ToastLevel::Error => NIIF_ERROR,
        },
        ..Default::default()
    };
    copy_wide(&mut nid.szTip, "eGuard ZTNA");
    copy_wide(&mut nid.szInfoTitle, &toast.title);
    copy_wide(&mut nid.szInfo, &toast.body);
    if Shell_NotifyIconW(NIM_ADD, &nid).as_bool() {
        // Keep the icon long enough for the shell to show the notification.
        std::thread::sleep(std::time::Duration::from_secs(8));
        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
    } else {
        tracing::warn!(title = %toast.title, "Shell_NotifyIconW(NIM_ADD) failed");
    }
    let _ = DestroyWindow(hwnd);
}

/// Copies `value` into a fixed UTF-16 buffer, always NUL-terminated.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn copy_wide(dst: &mut [u16], value: &str) {
    let max = dst.len().saturating_sub(1);
    let mut n = 0;
    for unit in value.encode_utf16().take(max) {
        dst[n] = unit;
        n += 1;
    }
    for slot in dst.iter_mut().skip(n) {
        *slot = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcome_classification() {
        assert_eq!(launch_outcome_toast("Lab", Ok(())).title, "Session granted");
        let t = launch_outcome_toast("Lab", Err("request pending approval (challenge 4)"));
        assert_eq!(
            (t.title.as_str(), t.level),
            ("Pending approval", ToastLevel::Info)
        );
        let t = launch_outcome_toast("Lab", Err("policy denied: outside business hours"));
        assert_eq!(t.title, "Access denied");
        assert!(t.body.contains("outside business hours"));
        let t = launch_outcome_toast(
            "Lab",
            Err(&agent_api::AgentAuthError::Missing.to_string()),
        );
        assert_eq!(t.title, "Reinstall required");
        assert!(t.body.contains("new installer from the admin portal"));
        let t = launch_outcome_toast("Lab", Err("gateway handshake timed out"));
        assert_eq!(
            (t.title.as_str(), t.level),
            ("Gateway unreachable", ToastLevel::Warning)
        );
        assert_eq!(
            launch_outcome_toast("Lab", Err("boom")).title,
            "Connection failed"
        );
    }

    #[test]
    fn body_is_truncated() {
        let long = "x".repeat(500);
        let t = launch_outcome_toast("A", Err(&long));
        assert!(t.body.chars().count() <= 204);
        assert!(t.body.ends_with('…'));
    }

    #[test]
    fn copy_wide_terminates_and_truncates() {
        let mut buf = [7u16; 4];
        copy_wide(&mut buf, "abcdef");
        assert_eq!(buf, [97, 98, 99, 0]);
        copy_wide(&mut buf, "z");
        assert_eq!(buf, [122, 0, 0, 0]);
    }
}
