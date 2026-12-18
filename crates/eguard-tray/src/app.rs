use anyhow::{anyhow, Result};
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(target_os = "windows")]
use windows::core::PCWSTR;
#[cfg(target_os = "windows")]
use windows::Win32::UI::Shell::ShellExecuteW;
#[cfg(target_os = "windows")]
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

pub fn open_admin_ui() -> Result<()> {
    open_external_url(&admin_ui_url())
}

/// Adds/removes `HKCU\...\Run\eGuardTray` (same entry the installer writes).
pub fn set_tray_autostart(enabled: bool) -> Result<()> {
    #[cfg(not(target_os = "windows"))]
    let _ = enabled;
    #[cfg(target_os = "windows")]
    {
        /// Value name of the per-user startup entry written by the installer.
        const TRAY_RUN_VALUE: &str = "eGuardTray";
        use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
        use windows::Win32::System::Registry::{
            RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
            KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
        };
        let subkey = wide(r"Software\Microsoft\Windows\CurrentVersion\Run");
        let value_name = wide(TRAY_RUN_VALUE);
        let mut key = HKEY::default();
        unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey.as_ptr()),
                0,
                None,
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                None,
                &mut key,
                None,
            )
            .ok()?;
        }
        let result = if enabled {
            let exe = std::env::current_exe()?;
            let command = wide(&tray_autostart_command(&exe.display().to_string()));
            let bytes = unsafe {
                std::slice::from_raw_parts(command.as_ptr() as *const u8, command.len() * 2)
            };
            unsafe { RegSetValueExW(key, PCWSTR(value_name.as_ptr()), 0, REG_SZ, Some(bytes)).ok() }
        } else {
            let status = unsafe { RegDeleteValueW(key, PCWSTR(value_name.as_ptr())) };
            if status == ERROR_FILE_NOT_FOUND {
                Ok(())
            } else {
                status.ok()
            }
        };
        unsafe {
            let _ = RegCloseKey(key);
        }
        result?;
        return Ok(());
    }
    #[allow(unreachable_code)]
    Err(anyhow!("tray autostart is only implemented for Windows"))
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn tray_autostart_command(exe_path: &str) -> String {
    format!("\"{exe_path}\" tray")
}

fn admin_ui_url() -> String {
    std::env::var("EGUARD_ADMIN_UI_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(resolve_admin_ui_url_from_config)
        .unwrap_or_else(|| "https://127.0.0.1:1443/admin".to_string())
}

fn resolve_admin_ui_url_from_config() -> Option<String> {
    let path = PathBuf::from(r"C:\ProgramData\eGuard\bootstrap.conf");
    let raw = fs::read_to_string(path).ok()?;
    let mut address = None;
    for line in raw.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("address = ") {
            address = Some(value.trim().trim_matches('"').to_string());
            break;
        }
    }
    let address = address?
        .trim()
        .trim_matches('[')
        .trim_matches(']')
        .to_string();
    if address.is_empty() {
        return None;
    }
    Some(format!("https://{}:1443/admin", address))
}

pub fn open_local_path(path: &Path) -> Result<()> {
    open_shell_target(path.to_string_lossy().as_ref())
}

pub fn open_external_url(target: &str) -> Result<()> {
    open_shell_target(target)
}

fn open_shell_target(target: &str) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        let operation = wide("open");
        let target = wide(target);
        let result = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(operation.as_ptr()),
                PCWSTR(target.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        let code = result.0 as isize;
        if code <= 32 {
            return Err(anyhow!(
                "failed to open external URL (ShellExecuteW={code})"
            ));
        }
        return Ok(());
    }

    #[allow(unreachable_code)]
    Err(anyhow!(
        "opening shell targets is only implemented for Windows in this crate"
    ))
}

#[cfg(target_os = "windows")]
fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn autostart_command_matches_installer() {
        assert_eq!(
            super::tray_autostart_command(r"C:\Program Files\eGuard\eguard-tray.exe"),
            r#""C:\Program Files\eGuard\eguard-tray.exe" tray"#
        );
    }
}
