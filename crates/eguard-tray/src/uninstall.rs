//! Token-gated agent uninstall from the tray.
//!
//! The tray never validates the token itself: it elevates
//! `msiexec /x {ProductCode} EGUARD_UNINSTALL_TOKEN="<t>"` and the MSI's
//! deferred `CaAuthorizeUninstall` custom action consumes the token with the
//! server before anything is removed. A rejected token makes the action fail,
//! which rolls back the uninstall and surfaces as msiexec exit 1603.

use anyhow::{anyhow, Result};

/// UpgradeCode of `installer/windows/eguard-agent.wxs`.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub const EGUARD_AGENT_UPGRADE_CODE: &str = "{6D7F74EE-4F2E-4B90-BB77-9D1B8E4E8A11}";
const MSI_TOKEN_PROPERTY: &str = "EGUARD_UNINSTALL_TOKEN";
const MAX_TOKEN_LEN: usize = 256;

const ERROR_SUCCESS: u32 = 0;
const ERROR_CANCELLED: u32 = 1223;
const ERROR_INSTALL_USEREXIT: u32 = 1602;
const ERROR_INSTALL_FAILURE: u32 = 1603;
const ERROR_INSTALL_ALREADY_RUNNING: u32 = 1618;
const ERROR_SUCCESS_REBOOT_INITIATED: u32 = 1641;
const ERROR_SUCCESS_REBOOT_REQUIRED: u32 = 3010;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninstallOutcome {
    Success,
    SuccessRebootRequired,
    Cancelled,
    TokenRejected,
    InstallerBusy,
    Failed(u32),
}

impl UninstallOutcome {
    pub fn from_exit_code(code: u32) -> Self {
        match code {
            ERROR_SUCCESS => Self::Success,
            ERROR_SUCCESS_REBOOT_REQUIRED | ERROR_SUCCESS_REBOOT_INITIATED => {
                Self::SuccessRebootRequired
            }
            ERROR_INSTALL_USEREXIT | ERROR_CANCELLED => Self::Cancelled,
            // The authorization custom action is the only step expected to
            // fail on a healthy uninstall; any other failure is in the log.
            ERROR_INSTALL_FAILURE => Self::TokenRejected,
            ERROR_INSTALL_ALREADY_RUNNING => Self::InstallerBusy,
            other => Self::Failed(other),
        }
    }

    pub fn is_success(self) -> bool {
        matches!(self, Self::Success | Self::SuccessRebootRequired)
    }

    pub fn message(self) -> String {
        match self {
            Self::Success => "eGuard Agent was uninstalled.".to_string(),
            Self::SuccessRebootRequired => {
                "eGuard Agent was uninstalled. Restart Windows to finish removal.".to_string()
            }
            Self::Cancelled => "Cancelled".to_string(),
            Self::TokenRejected => "Token invalid, expired or already used".to_string(),
            Self::InstallerBusy => {
                "Another installation is in progress. Try again when it finishes.".to_string()
            }
            Self::Failed(code) => format!("Uninstall failed (msiexec exit code {code})."),
        }
    }
}

/// Trim and validate a user-entered token. The token is double-quoted on
/// the msiexec command line, so quotes, backslashes, whitespace and control
/// characters are rejected.
pub fn normalize_token(raw: &str) -> Result<String> {
    let token = raw.trim();
    if token.is_empty() {
        return Err(anyhow!(
            "Enter the one-time uninstall token from your administrator."
        ));
    }
    if token.len() > MAX_TOKEN_LEN
        || !token
            .chars()
            .all(|c| c.is_ascii_graphic() && c != '"' && c != '\\')
    {
        return Err(anyhow!("The uninstall token contains invalid characters."));
    }
    Ok(token.to_string())
}

/// True for a braced GUID like `{6D7F74EE-4F2E-4B90-BB77-9D1B8E4E8A11}`.
pub fn is_product_code(value: &str) -> bool {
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

/// msiexec parameters for an interactive (basic UI) token-gated uninstall.
pub fn msiexec_uninstall_params(product_code: &str, token: &str) -> String {
    format!("/x {product_code} {MSI_TOKEN_PROPERTY}=\"{token}\" /qb /norestart")
}

/// Elevate msiexec and block until it exits. Must not run on the UI thread.
pub fn uninstall_agent_with_token(raw_token: &str) -> Result<UninstallOutcome> {
    let token = normalize_token(raw_token)?;
    let product_code = platform::find_product_code()
        .filter(|code| is_product_code(code))
        .ok_or_else(|| {
            anyhow!("eGuard Agent is not installed via Windows Installer on this device.")
        })?;
    let code = platform::run_elevated_and_wait(
        r"C:\Windows\System32\msiexec.exe",
        &msiexec_uninstall_params(&product_code, &token),
    )?;
    Ok(UninstallOutcome::from_exit_code(code))
}

#[cfg(target_os = "windows")]
mod platform {
    use anyhow::{anyhow, Result};
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, WAIT_OBJECT_0};
    use windows::Win32::System::ApplicationInstallationAndServicing::MsiEnumRelatedProductsW;
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
    use windows::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub(super) fn find_product_code() -> Option<String> {
        let upgrade = wide(super::EGUARD_AGENT_UPGRADE_CODE);
        let mut buf = [0u16; 39];
        // SAFETY: NUL-terminated input; buffer holds a 38-char GUID + NUL.
        let rc = unsafe {
            MsiEnumRelatedProductsW(PCWSTR(upgrade.as_ptr()), 0, 0, PWSTR(buf.as_mut_ptr()))
        };
        if rc != 0 {
            return None;
        }
        let len = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..len]))
    }

    /// `runas` the executable and wait for its exit code. A declined UAC
    /// prompt is reported as exit code 1223 (ERROR_CANCELLED).
    pub(super) fn run_elevated_and_wait(executable: &str, parameters: &str) -> Result<u32> {
        let verb = wide("runas");
        let file = wide(executable);
        let params = wide(parameters);
        let mut info = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
            lpVerb: PCWSTR(verb.as_ptr()),
            lpFile: PCWSTR(file.as_ptr()),
            lpParameters: PCWSTR(params.as_ptr()),
            nShow: SW_SHOWNORMAL.0,
            ..Default::default()
        };
        // SAFETY: all strings are NUL-terminated and outlive the call.
        if let Err(err) = unsafe { ShellExecuteExW(&mut info) } {
            if err.code() == ERROR_CANCELLED.to_hresult() {
                return Ok(ERROR_CANCELLED.0);
            }
            return Err(anyhow!("could not start the uninstaller: {err}"));
        }
        let process = info.hProcess;
        if process.is_invalid() {
            return Err(anyhow!("the uninstaller started without a process handle"));
        }
        // SAFETY: `process` is a valid handle owned by us until CloseHandle.
        let result = unsafe {
            let waited = WaitForSingleObject(process, INFINITE);
            let mut code = 0u32;
            let exit = if waited == WAIT_OBJECT_0 {
                GetExitCodeProcess(process, &mut code)
                    .map(|_| code)
                    .map_err(|err| anyhow!("could not read the uninstaller exit code: {err}"))
            } else {
                Err(anyhow!("waiting for the uninstaller failed"))
            };
            let _ = CloseHandle(process);
            exit
        };
        result
    }
}

#[cfg(not(target_os = "windows"))]
mod platform {
    use anyhow::{anyhow, Result};

    pub(super) fn find_product_code() -> Option<String> {
        None
    }

    pub(super) fn run_elevated_and_wait(_executable: &str, _parameters: &str) -> Result<u32> {
        Err(anyhow!("uninstall is only available on Windows"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_map_to_user_outcomes() {
        assert_eq!(
            UninstallOutcome::from_exit_code(0),
            UninstallOutcome::Success
        );
        assert_eq!(
            UninstallOutcome::from_exit_code(3010),
            UninstallOutcome::SuccessRebootRequired
        );
        assert_eq!(
            UninstallOutcome::from_exit_code(1641),
            UninstallOutcome::SuccessRebootRequired
        );
        assert_eq!(
            UninstallOutcome::from_exit_code(1602),
            UninstallOutcome::Cancelled
        );
        assert_eq!(
            UninstallOutcome::from_exit_code(1223),
            UninstallOutcome::Cancelled
        );
        assert_eq!(
            UninstallOutcome::from_exit_code(1603),
            UninstallOutcome::TokenRejected
        );
        assert_eq!(
            UninstallOutcome::from_exit_code(1618),
            UninstallOutcome::InstallerBusy
        );
        assert_eq!(
            UninstallOutcome::from_exit_code(1605),
            UninstallOutcome::Failed(1605)
        );
    }

    #[test]
    fn outcome_messages_match_ui_copy() {
        assert_eq!(
            UninstallOutcome::TokenRejected.message(),
            "Token invalid, expired or already used"
        );
        assert_eq!(UninstallOutcome::Cancelled.message(), "Cancelled");
        assert!(UninstallOutcome::Failed(1605).message().contains("1605"));
        assert!(UninstallOutcome::Success.is_success());
        assert!(UninstallOutcome::SuccessRebootRequired.is_success());
        assert!(!UninstallOutcome::TokenRejected.is_success());
    }

    #[test]
    fn token_normalization() {
        assert_eq!(
            normalize_token("  abc-123_XYZ \r\n").unwrap(),
            "abc-123_XYZ"
        );
        assert_eq!(normalize_token("Str0ng!#&;x").unwrap(), "Str0ng!#&;x");
        assert_eq!(
            normalize_token("   ").unwrap_err().to_string(),
            "Enter the one-time uninstall token from your administrator."
        );
        for bad in ["a b", "a\"b", "a\\b", "a\tb", "ä-token"] {
            assert!(normalize_token(bad).is_err(), "{bad}");
        }
        assert!(normalize_token(&"a".repeat(MAX_TOKEN_LEN + 1)).is_err());
    }

    #[test]
    fn product_code_shape() {
        assert!(is_product_code(EGUARD_AGENT_UPGRADE_CODE));
        assert!(is_product_code("{a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d}"));
        assert!(!is_product_code("A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5D"));
        assert!(!is_product_code("{A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5}"));
        assert!(!is_product_code(""));
    }

    #[test]
    fn msiexec_params_use_token_property_without_powershell() {
        let params = msiexec_uninstall_params("{A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5D}", "tok-1");
        assert_eq!(
            params,
            "/x {A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5D} EGUARD_UNINSTALL_TOKEN=\"tok-1\" /qb /norestart"
        );
    }
}
