use std::fs;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(target_os = "windows")]
use std::{os::windows::process::CommandExt, process::Stdio};

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

use anyhow::{anyhow, Context, Result};

use crate::types::SshLaunchRequest;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshLaunchMode {
    BrowserHtml5,
    Putty,
    NativeSsh,
}

#[derive(Debug)]
pub struct SshLaunchOutcome {
    pub mode: SshLaunchMode,
    pub child: Option<Child>,
    pub cleanup_paths: Vec<PathBuf>,
}

#[cfg(target_os = "windows")]
fn configure_hidden_console_command(cmd: &mut Command) {
    cmd.creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stderr(Stdio::null());
}

pub fn launch_ssh_request(request: &SshLaunchRequest) -> Result<SshLaunchOutcome> {
    let mode = resolve_ssh_launch_mode(request);
    match mode {
        SshLaunchMode::BrowserHtml5 => {
            open_external_url(&request.target)?;
            Ok(SshLaunchOutcome {
                mode: SshLaunchMode::BrowserHtml5,
                child: None,
                cleanup_paths: Vec::new(),
            })
        }
        SshLaunchMode::Putty => {
            let child = launch_putty(request)?;
            Ok(SshLaunchOutcome {
                mode: SshLaunchMode::Putty,
                child: Some(child),
                cleanup_paths: Vec::new(),
            })
        }
        SshLaunchMode::NativeSsh => {
            let (child, cleanup_paths) = launch_native_ssh(request)?;
            Ok(SshLaunchOutcome {
                mode: SshLaunchMode::NativeSsh,
                child: Some(child),
                cleanup_paths,
            })
        }
    }
}

pub fn resolve_ssh_launch_mode(request: &SshLaunchRequest) -> SshLaunchMode {
    let preferred = request
        .launcher
        .as_deref()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if preferred == "browser" || preferred == "html5" || preferred == "web" {
        return SshLaunchMode::BrowserHtml5;
    }
    if preferred == "putty" {
        return SshLaunchMode::Putty;
    }
    if request
        .private_key_pem
        .as_deref()
        .is_some_and(|v| !v.trim().is_empty())
    {
        return SshLaunchMode::NativeSsh;
    }
    if preferred == "ssh" || preferred == "openssh" {
        return SshLaunchMode::NativeSsh;
    }
    if target_is_web_url(&request.target) {
        return SshLaunchMode::BrowserHtml5;
    }
    if find_putty().is_some() {
        return SshLaunchMode::Putty;
    }
    SshLaunchMode::NativeSsh
}

fn target_is_web_url(target: &str) -> bool {
    let lower = target.trim().to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

fn launch_putty(request: &SshLaunchRequest) -> Result<Child> {
    if request
        .private_key_pem
        .as_deref()
        .is_some_and(|key| !key.trim().is_empty())
    {
        return Err(anyhow!("PuTTY cannot use the supplied PEM private key. Choose OpenSSH in Settings > Clients > SSH."));
    }
    let putty = resolve_putty_executable(request.client_path.as_deref())?;
    let mut cmd = Command::new(putty);
    cmd.arg("-ssh");
    cmd.arg(request.target.trim());
    if let Some(port) = request.port {
        cmd.arg("-P").arg(port.to_string());
    }
    if let Some(user) = request.user.as_deref().filter(|v| !v.trim().is_empty()) {
        cmd.arg("-l").arg(user.trim());
    }
    if let Some(password) = request.password.as_deref().filter(|v| !v.trim().is_empty()) {
        cmd.arg("-pw").arg(password);
    }
    spawn_detached(cmd, "putty")
}

fn launch_native_ssh(request: &SshLaunchRequest) -> Result<(Child, Vec<PathBuf>)> {
    let ssh_exe = resolve_openssh_executable(request.client_path.as_deref())?;
    let target = match request.user.as_deref() {
        Some(user) if !user.trim().is_empty() => format!("{}@{}", user.trim(), request.target),
        _ => request.target.clone(),
    };
    let mut cmd = Command::new(ssh_exe);
    let mut cleanup_paths = Vec::new();
    if let Some(port) = request.port {
        cmd.arg("-p").arg(port.to_string());
    }
    if let Some(key_pem) = request
        .private_key_pem
        .as_deref()
        .filter(|v| !v.trim().is_empty())
    {
        let key_path = write_temp_key_file(key_pem)?;
        cmd.arg("-i").arg(&key_path);
        cleanup_paths.push(key_path);
    }
    // Password credential (PAM) with OpenSSH: ssh refuses to read a password from a
    // pipe, so hand it over via SSH_ASKPASS. The askpass program is this executable
    // (`eguard-tray askpass <file>`), which prints the secret once and deletes the file.
    if let Some(password) = request.password.as_deref().filter(|v| !v.trim().is_empty()) {
        let secret_path = write_temp_secret_file(password)?;
        cleanup_paths.push(secret_path.clone());
        let askpass_exe = std::env::current_exe().context("resolve askpass executable")?;
        // ssh only honours SSH_ASKPASS when it has no controlling terminal unless
        // SSH_ASKPASS_REQUIRE=force (OpenSSH >= 8.4, which Windows 10/11 ship).
        cmd.env("SSH_ASKPASS", &askpass_exe);
        cmd.env("SSH_ASKPASS_REQUIRE", "force");
        cmd.env("EGUARD_ASKPASS_FILE", &secret_path);
        cmd.env("DISPLAY", "eguard:0");
        cmd.arg("-o").arg("NumberOfPasswordPrompts=1");
        cmd.arg("-o").arg("StrictHostKeyChecking=accept-new");
        cmd.arg("-o")
            .arg("PreferredAuthentications=password,keyboard-interactive");
    }
    cmd.arg(target);
    let child = spawn_detached(cmd, "ssh")?;
    Ok((child, cleanup_paths))
}

fn spawn_detached(mut cmd: Command, label: &str) -> Result<Child> {
    // The SSH client is an interactive terminal: it needs a visible console
    // (previously launched with CREATE_NO_WINDOW -> nothing appeared for the user).
    #[cfg(target_os = "windows")]
    if label == "ssh" {
        const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
        cmd.creation_flags(CREATE_NEW_CONSOLE);
    }
    let _ = label;
    cmd.spawn()
        .with_context(|| format!("launch {label} client"))
}

fn write_temp_secret_file(secret: &str) -> Result<PathBuf> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "eguard-pam-secret-{}-{stamp}-{}.txt",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| -> Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path).context("create one-shot secret file")?;
        // Restrict the empty file before writing any secret bytes.
        apply_restrictive_key_file_permissions(&path)?;
        file.write_all(secret.as_bytes())
            .context("write one-shot secret file")?;
        Ok(())
    })();
    if let Err(err) = result {
        let _ = fs::remove_file(&path);
        return Err(err);
    }
    Ok(path)
}

/// RAII cleanup also covers template errors and failed process creation.
#[derive(Debug)]
pub struct OneShotSecret {
    path: PathBuf,
}

impl OneShotSecret {
    pub fn new(secret: &str) -> Result<Self> {
        Ok(Self {
            path: write_temp_secret_file(secret)?,
        })
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Run on the child watcher thread. Remove on exit or timeout, whichever is first.
    pub fn wait_until_exit(self, exited: impl FnMut() -> bool) {
        self.wait_until_exit_for(std::time::Duration::from_secs(30), exited);
    }

    fn wait_until_exit_for(self, timeout: std::time::Duration, mut exited: impl FnMut() -> bool) {
        let start = std::time::Instant::now();
        while !exited() && start.elapsed() < timeout {
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }
}

impl Drop for OneShotSecret {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// `eguard-tray askpass`: print the one-shot secret for SSH_ASKPASS and remove it.
pub fn run_askpass() -> Result<()> {
    use std::io::Write;
    let path = std::env::var_os("EGUARD_ASKPASS_FILE")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow!("EGUARD_ASKPASS_FILE not set"))?;
    let secret = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let _ = fs::remove_file(&path);
    let mut out = std::io::stdout().lock();
    out.write_all(secret.trim_end_matches(['\r', '\n']).as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

fn write_temp_key_file(private_key_pem: &str) -> Result<PathBuf> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let path = std::env::temp_dir().join(format!("eguard-pam-ssh-{stamp}.pem"));
    fs::write(&path, private_key_pem)
        .with_context(|| format!("write temp ssh key {}", path.display()))?;
    apply_restrictive_key_file_permissions(&path)
        .with_context(|| format!("restrict temp ssh key permissions {}", path.display()))?;
    Ok(path)
}

fn apply_restrictive_key_file_permissions(path: &PathBuf) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        restrict_windows_file_acl(path)?;
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn restrict_windows_file_acl(path: &PathBuf) -> Result<()> {
    let user = current_windows_account_name()?;
    let mut cmd = Command::new("icacls");
    cmd.arg(path)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg(format!("{user}:R"))
        .arg("/grant:r")
        .arg("SYSTEM:F")
        .arg("/grant:r")
        .arg("Administrators:F");
    configure_hidden_console_command(&mut cmd);
    let status = cmd.status().context("apply restrictive ACL with icacls")?;
    if !status.success() {
        return Err(anyhow!(
            "icacls failed while restricting SSH key temp file ACL"
        ));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn current_windows_account_name() -> Result<String> {
    if let Ok(value) = std::env::var("USERNAME") {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    let mut cmd = Command::new("whoami");
    configure_hidden_console_command(&mut cmd);
    let output = cmd
        .output()
        .context("resolve current Windows account with whoami")?;
    if !output.status.success() {
        return Err(anyhow!(
            "whoami failed while resolving current Windows account"
        ));
    }
    let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if value.is_empty() {
        return Err(anyhow!("current Windows account is empty"));
    }
    Ok(value)
}

/// A configured path (Settings > Clients) wins over discovery. A configured path
/// that does not exist is an error: silently using another client would hide it.
fn configured_executable(client_path: Option<&str>, label: &str) -> Result<Option<String>> {
    let Some(path) = client_path
        .map(|value| value.trim().trim_matches('"').trim())
        .filter(|value| !value.is_empty())
    else {
        return Ok(None);
    };
    if std::path::Path::new(path).is_file() {
        return Ok(Some(path.to_string()));
    }
    Err(anyhow!(
        "{label} not found at `{path}`. Fix the path in Settings > Clients > SSH."
    ))
}

fn resolve_putty_executable(client_path: Option<&str>) -> Result<String> {
    if let Some(path) = configured_executable(client_path, "PuTTY")? {
        return Ok(path);
    }
    find_putty().ok_or_else(|| {
        anyhow!(
            "PuTTY client `putty.exe` not found. Install PuTTY or change Settings > Clients > SSH."
        )
    })
}

/// OpenSSH as an SSH launch without a configured path would find it.
pub fn find_openssh() -> Option<String> {
    find_in_path(&["ssh.exe"])
}

fn resolve_openssh_executable(client_path: Option<&str>) -> Result<String> {
    if let Some(path) = configured_executable(client_path, "OpenSSH")? {
        return Ok(path);
    }
    find_openssh().ok_or_else(|| {
        anyhow!("OpenSSH client `ssh.exe` not found in PATH. Install OpenSSH or change Settings > Clients > SSH.")
    })
}

/// PuTTY as an SSH launch without a configured path would find it.
pub fn find_putty() -> Option<String> {
    find_in_path(&["putty.exe"]).or_else(|| {
        let mut candidates: Vec<PathBuf> = [
            ("ProgramFiles", r"PuTTY\putty.exe"),
            ("ProgramFiles(x86)", r"PuTTY\putty.exe"),
            ("LOCALAPPDATA", r"Programs\PuTTY\putty.exe"),
        ]
        .iter()
        .filter_map(|(var, rel)| std::env::var_os(var).map(|root| PathBuf::from(root).join(rel)))
        .collect();
        candidates.push(PathBuf::from(r"C:\Program Files\PuTTY\putty.exe"));
        candidates.push(PathBuf::from(r"C:\Program Files (x86)\PuTTY\putty.exe"));
        candidates
            .into_iter()
            .find(|path| path.is_file())
            .map(|path| path.to_string_lossy().into_owned())
    })
}

fn find_in_path(candidates: &[&str]) -> Option<String> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        for candidate in candidates {
            let full = dir.join(candidate);
            if full.is_file() {
                return Some(full.to_string_lossy().into_owned());
            }
        }
    }
    None
}

fn open_external_url(target: &str) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        use windows::core::PCWSTR;
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let operation: Vec<u16> = "open".encode_utf16().chain(std::iter::once(0)).collect();
        let wide_target: Vec<u16> = target.encode_utf16().chain(std::iter::once(0)).collect();
        let result = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(operation.as_ptr()),
                PCWSTR(wide_target.as_ptr()),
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
        "opening external URLs is only implemented for Windows"
    ))
}

#[cfg(test)]
mod tests {
    use super::{resolve_ssh_launch_mode, SshLaunchMode};
    use crate::types::SshLaunchRequest;

    #[test]
    fn one_shot_secret_is_removed_on_fake_child_exit_and_timeout() {
        for exited in [true, false] {
            let secret = super::OneShotSecret::new("test-only-secret").unwrap();
            let path = secret.path().to_owned();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "test-only-secret");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
            secret.wait_until_exit_for(std::time::Duration::ZERO, || exited);
            assert!(!path.exists());
        }
    }

    #[test]
    fn one_shot_secret_is_removed_on_launch_error() {
        let secret = super::OneShotSecret::new("test-only-secret").unwrap();
        let path = secret.path().to_owned();
        drop(secret);
        assert!(!path.exists());
    }

    #[test]
    fn explicit_putty_is_not_silently_changed_for_private_keys() {
        let req = SshLaunchRequest {
            launcher: Some("putty".into()),
            private_key_pem: Some("test-only-key".into()),
            ..Default::default()
        };
        assert_eq!(resolve_ssh_launch_mode(&req), SshLaunchMode::Putty);
    }

    #[test]
    fn prefers_browser_mode_for_http_targets() {
        let req = SshLaunchRequest {
            target: "https://ssh.internal.example/terminal".to_string(),
            ..Default::default()
        };
        assert_eq!(resolve_ssh_launch_mode(&req), SshLaunchMode::BrowserHtml5);
    }

    #[test]
    fn explicit_client_path_wins_over_discovery() {
        let dir = std::env::temp_dir().join(format!("eguard-pam-path-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("my-putty.exe");
        std::fs::write(&exe, b"").unwrap();
        let path = exe.to_string_lossy().into_owned();
        assert_eq!(super::resolve_putty_executable(Some(&path)).unwrap(), path);
        assert_eq!(
            super::resolve_openssh_executable(Some(&format!(" \"{path}\" "))).unwrap(),
            path
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_explicit_client_path_errors_with_the_path() {
        let missing = "/nonexistent/eguard/putty.exe";
        let err = super::resolve_putty_executable(Some(missing))
            .unwrap_err()
            .to_string();
        assert!(err.contains(missing), "{err}");
        assert!(err.contains("PuTTY not found at"), "{err}");
        assert!(err.contains("Settings > Clients > SSH"), "{err}");
        let err = super::resolve_openssh_executable(Some(missing))
            .unwrap_err()
            .to_string();
        assert!(err.contains(missing), "{err}");
    }

    #[test]
    fn no_client_path_keeps_discovery_behaviour() {
        assert_eq!(
            super::resolve_putty_executable(None).ok(),
            super::find_putty()
        );
        assert_eq!(
            super::resolve_putty_executable(Some("  ")).ok(),
            super::find_putty()
        );
        assert_eq!(
            super::resolve_openssh_executable(None).ok(),
            super::find_in_path(&["ssh.exe"])
        );
    }

    #[test]
    fn honors_explicit_putty_launcher() {
        let req = SshLaunchRequest {
            target: "127.0.0.1".to_string(),
            launcher: Some("putty".to_string()),
            ..Default::default()
        };
        assert_eq!(resolve_ssh_launch_mode(&req), SshLaunchMode::Putty);
    }
}
