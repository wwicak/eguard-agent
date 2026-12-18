//! Pure decision logic for the remote `uninstall` command.
//!
//! Platform executors live in `device_actions.rs`; everything here is
//! side-effect free so it can be unit-tested on any host.

/// UpgradeCode of `installer/windows/eguard-agent.wxs`.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(super) const EGUARD_AGENT_UPGRADE_CODE: &str = "{6D7F74EE-4F2E-4B90-BB77-9D1B8E4E8A11}";
/// MSI property consumed by the `CaAuthorizeUninstall` custom action.
pub(super) const MSI_TOKEN_PROPERTY: &str = "EGUARD_UNINSTALL_TOKEN";
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(super) const REMOTE_UNINSTALL_LOG: &str = r"C:\Windows\Temp\eguard-remote-uninstall.log";
/// Delay before msiexec starts so the command ack reaches the server first.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(super) const REMOTE_UNINSTALL_DELAY_SECS: u64 = 10;

pub(super) const POLICY_DISABLED_DETAIL: &str =
    "remote uninstall is disabled by policy (response.allow_remote_uninstall=false)";
pub(super) const MISSING_TOKEN_DETAIL: &str =
    "remote uninstall rejected: missing server-issued uninstall_token";
pub(super) const MALFORMED_TOKEN_DETAIL: &str =
    "remote uninstall rejected: malformed uninstall_token";

const MAX_TOKEN_LEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UninstallPlatform {
    Windows,
    /// Linux/macOS: enrollment-bound `auth_token` check, then native path.
    Other,
}

impl UninstallPlatform {
    pub(super) fn current() -> Self {
        if cfg!(target_os = "windows") {
            Self::Windows
        } else {
            Self::Other
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum UninstallDecision {
    /// Fail the command with this detail.
    Reject(String),
    /// Windows: hand the one-time token to the MSI, which validates and
    /// consumes it in its deferred authorization custom action.
    WindowsMsi { token: String },
    /// Non-Windows: proceed with the enrollment-bound `auth_token` check.
    EnrollmentBound,
}

pub(super) fn decide_remote_uninstall(
    allow_remote_uninstall: bool,
    platform: UninstallPlatform,
    payload_json: &str,
) -> UninstallDecision {
    if !allow_remote_uninstall {
        return UninstallDecision::Reject(POLICY_DISABLED_DETAIL.to_string());
    }
    match platform {
        UninstallPlatform::Other => UninstallDecision::EnrollmentBound,
        // The server-issued one-time token replaces the enrollment-hash check:
        // the MSI refuses to remove anything unless the server consumes it.
        UninstallPlatform::Windows => match parse_uninstall_token(payload_json) {
            Ok(token) => UninstallDecision::WindowsMsi { token },
            Err(detail) => UninstallDecision::Reject(detail.to_string()),
        },
    }
}

/// Extract `uninstall_token` from the command payload. `auth_token` is the
/// Linux enrollment token and is intentionally not accepted as a fallback.
pub(super) fn parse_uninstall_token(payload_json: &str) -> Result<String, &'static str> {
    let raw = serde_json::from_str::<serde_json::Value>(payload_json)
        .ok()
        .and_then(|value| {
            value
                .get("uninstall_token")
                .and_then(|t| t.as_str())
                .map(str::to_string)
        })
        .unwrap_or_default();
    let token = raw.trim();
    if token.is_empty() {
        return Err(MISSING_TOKEN_DETAIL);
    }
    if !is_msi_safe_token(token) {
        return Err(MALFORMED_TOKEN_DETAIL);
    }
    Ok(token.to_string())
}

/// The token is double-quoted on the msiexec command line and again in the
/// MSI custom action command line. Any printable ASCII is accepted except the
/// characters that cannot be represented safely inside those quotes
/// (`"` and `\\`), whitespace and control characters. Server-generated
/// tokens are hex, so this only constrains admin-chosen custom tokens.
pub(super) fn is_msi_safe_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_TOKEN_LEN
        && token
            .chars()
            .all(|c| c.is_ascii_graphic() && c != '"' && c != '\\')
}

/// True for a braced GUID like `{6D7F74EE-4F2E-4B90-BB77-9D1B8E4E8A11}`.
pub(super) fn is_product_code(value: &str) -> bool {
    let Some(inner) = value.strip_prefix('{').and_then(|v| v.strip_suffix('}')) else {
        return false;
    };
    let groups: Vec<&str> = inner.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8usize, 4, 4, 4, 12])
            .all(|(g, len)| g.len() == len && g.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Raw msiexec argument string (passed verbatim, not re-quoted).
pub(super) fn msiexec_uninstall_args(product_code: &str, token: &str, log_path: &str) -> String {
    format!("/x {product_code} {MSI_TOKEN_PROPERTY}=\"{token}\" /qn /norestart /l*v \"{log_path}\"")
}

/// Same command line with the token replaced, for logs and dry-run detail.
pub(super) fn redacted_msiexec_command(product_code: &str, log_path: &str) -> String {
    format!(
        "msiexec.exe {}",
        msiexec_uninstall_args(product_code, "<redacted>", log_path)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn uninstall_policy_off_rejects_on_every_platform() {
        for platform in [UninstallPlatform::Windows, UninstallPlatform::Other] {
            let payload = format!(r#"{{"uninstall_token":"{TOKEN}"}}"#);
            assert_eq!(
                decide_remote_uninstall(false, platform, &payload),
                UninstallDecision::Reject(POLICY_DISABLED_DETAIL.to_string())
            );
        }
    }

    #[test]
    fn uninstall_windows_requires_uninstall_token() {
        let payload = format!(r#"{{"uninstall_token":"{TOKEN}","auth_token":"x"}}"#);
        assert_eq!(
            decide_remote_uninstall(true, UninstallPlatform::Windows, &payload),
            UninstallDecision::WindowsMsi {
                token: TOKEN.to_string()
            }
        );
        for payload in [
            "{}",
            r#"{"auth_token":"enroll-secret"}"#,
            "not json",
            r#"{"uninstall_token":"  "}"#,
        ] {
            assert_eq!(
                decide_remote_uninstall(true, UninstallPlatform::Windows, payload),
                UninstallDecision::Reject(MISSING_TOKEN_DETAIL.to_string()),
                "{payload}"
            );
        }
    }

    #[test]
    fn uninstall_windows_rejects_injection_shaped_tokens() {
        for bad in [
            r#"{"uninstall_token":"abc def"}"#,
            r#"{"uninstall_token":"abc\" /i evil.msi"}"#,
            r#"{"uninstall_token":"abc\\\" /qn"}"#,
            r#"{"uninstall_token":"abc\ttab"}"#,
        ] {
            assert_eq!(
                decide_remote_uninstall(true, UninstallPlatform::Windows, bad),
                UninstallDecision::Reject(MALFORMED_TOKEN_DETAIL.to_string()),
                "{bad}"
            );
        }
        let long = format!(
            r#"{{"uninstall_token":"{}"}}"#,
            "a".repeat(MAX_TOKEN_LEN + 1)
        );
        assert_eq!(
            decide_remote_uninstall(true, UninstallPlatform::Windows, &long),
            UninstallDecision::Reject(MALFORMED_TOKEN_DETAIL.to_string())
        );
    }

    #[test]
    fn uninstall_windows_accepts_admin_chosen_symbol_tokens() {
        let payload = r#"{"uninstall_token":"Str0ng!Token#2024&x;y"}"#;
        assert_eq!(
            decide_remote_uninstall(true, UninstallPlatform::Windows, payload),
            UninstallDecision::WindowsMsi {
                token: "Str0ng!Token#2024&x;y".to_string()
            }
        );
    }

    #[test]
    fn uninstall_non_windows_keeps_enrollment_bound_path() {
        assert_eq!(
            decide_remote_uninstall(true, UninstallPlatform::Other, "{}"),
            UninstallDecision::EnrollmentBound
        );
    }

    #[test]
    fn uninstall_product_code_shape() {
        assert!(is_product_code(EGUARD_AGENT_UPGRADE_CODE));
        assert!(is_product_code("{a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d}"));
        assert!(!is_product_code("6D7F74EE-4F2E-4B90-BB77-9D1B8E4E8A11"));
        assert!(!is_product_code("{6D7F74EE-4F2E-4B90-BB77-9D1B8E4E8A1}"));
        assert!(!is_product_code("{6D7F74EE-4F2E-4B90-BB77-9D1B8E4E8A1Z}"));
        assert!(!is_product_code("{x} & calc"));
    }

    #[test]
    fn uninstall_msiexec_command_line_shape_and_redaction() {
        let code = "{A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5D}";
        assert_eq!(
            msiexec_uninstall_args(code, TOKEN, REMOTE_UNINSTALL_LOG),
            format!(
                "/x {code} EGUARD_UNINSTALL_TOKEN=\"{TOKEN}\" /qn /norestart /l*v \"C:\\Windows\\Temp\\eguard-remote-uninstall.log\""
            )
        );
        let shown = redacted_msiexec_command(code, REMOTE_UNINSTALL_LOG);
        assert!(
            shown.contains("EGUARD_UNINSTALL_TOKEN=\"<redacted>\""),
            "{shown}"
        );
        assert!(!shown.contains(TOKEN));
    }
}
