use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};

use response::{CommandExecution, CommandOutcome};

use super::command_utils::{mdm_action_allowed, remove_path, run_command_sequence, write_marker};
use super::paths::resolve_agent_data_dir;
use super::payloads::{
    format_device_action_context, parse_device_action_payload, parse_locate_payload,
};
use super::remote_uninstall::{decide_remote_uninstall, UninstallDecision, UninstallPlatform};
use super::AgentRuntime;

impl AgentRuntime {
    pub(super) fn apply_device_lock(&self, payload_json: &str, exec: &mut CommandExecution) {
        let payload = parse_device_action_payload(payload_json);
        let context = format_device_action_context(&payload);

        if !mdm_action_allowed("lock") {
            exec.outcome = CommandOutcome::Ignored;
            exec.status = "failed";
            exec.detail = format!("device lock blocked by policy ({})", context);
            return;
        }

        let lock_result = {
            #[cfg(target_os = "windows")]
            {
                run_command_sequence(&[("rundll32.exe", &["user32.dll,LockWorkStation"])])
            }

            #[cfg(target_os = "macos")]
            {
                run_command_sequence(&[("pmset", &["displaysleepnow"])])
            }

            #[cfg(not(any(target_os = "windows", target_os = "macos")))]
            {
                run_command_sequence(&[
                    ("loginctl", &["lock-session"]),
                    ("xdg-screensaver", &["lock"]),
                ])
            }
        };

        if let Err(err) = lock_result {
            exec.outcome = CommandOutcome::Ignored;
            exec.status = "failed";
            exec.detail = format!("device lock failed ({}): {}", context, err);
        } else {
            exec.detail = format!("device lock command issued ({})", context);
        }
    }

    pub(super) fn apply_uninstall(&mut self, payload_json: &str, exec: &mut CommandExecution) {
        match decide_remote_uninstall(
            self.config.response.allow_remote_uninstall,
            UninstallPlatform::current(),
            payload_json,
        ) {
            UninstallDecision::Reject(detail) => {
                exec.outcome = CommandOutcome::Ignored;
                exec.status = "failed";
                exec.detail = detail;
            }
            UninstallDecision::WindowsMsi { token } => apply_uninstall_windows_msi(&token, exec),
            UninstallDecision::EnrollmentBound => {
                self.apply_uninstall_enrollment_bound(payload_json, exec)
            }
        }
    }

    fn apply_uninstall_enrollment_bound(
        &mut self,
        payload_json: &str,
        exec: &mut CommandExecution,
    ) {
        // Phase-2 (MITRE T1562.001): enforce enrollment-bound uninstall
        // authorization before any destructive action. The operator must supply
        // the enrollment token this agent was provisioned with as
        // command_data.auth_token; the agent validates it against the persisted
        // SHA-256. Fail closed on any mismatch/absence.
        if let Err(detail) = crate::lifecycle::uninstall_auth::verify(payload_json) {
            exec.outcome = CommandOutcome::Ignored;
            exec.status = "failed";
            exec.detail = detail;
            return;
        }

        static WARNING: std::sync::Once = std::sync::Once::new();
        WARNING.call_once(|| {
            tracing::warn!(
                "SECURITY: remote uninstall ENABLED and authorized (enrollment-bound auth token validated); destructive self-removal permitted (MITRE T1562.001)"
            );
        });

        #[cfg(not(target_os = "linux"))]
        {
            exec.outcome = CommandOutcome::Ignored;
            exec.status = "failed";
            exec.detail =
                "remote uninstall not supported on this platform (linux/deb only)".to_string();
            return;
        }

        #[cfg(target_os = "linux")]
        {
            let marker = resolve_agent_data_dir().join("uninstalling");
            if marker.exists() {
                exec.outcome = CommandOutcome::Applied;
                exec.status = "completed";
                exec.detail = "remote uninstall already in progress".to_string();
                return;
            }

            let command_succeeds = |program: &str, args: &[&str]| {
                Command::new(program)
                    .args(args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|status| status.success())
                    .unwrap_or(false)
            };
            let dpkg_managed = command_succeeds("dpkg", &["-s", "eguard-agent"]);
            let package_tools_present = command_succeeds("dpkg", &["--version"])
                && command_succeeds("apt-get", &["--version"]);
            if !dpkg_managed || !package_tools_present {
                exec.outcome = CommandOutcome::Ignored;
                exec.status = "failed";
                exec.detail =
                    "remote uninstall requires a dpkg-managed install; manual removal required"
                        .to_string();
                return;
            }

            let unit_suffix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_millis())
                .unwrap_or_default();
            let unit_name = format!(
                "eguard-agent-uninstall-{}-{unit_suffix}",
                std::process::id()
            );
            let shell_quote = |raw: &str| format!("'{}'", raw.replace('\'', "'\"'\"'"));
            let marker_path = marker.to_string_lossy();
            let trap_action = format!("rm -f -- {}", shell_quote(&marker_path));
            let teardown = format!(
                "trap {} EXIT; sleep 15; apt-get -y purge eguard-agent",
                shell_quote(&trap_action)
            );
            let command_display = format!(
                "systemd-run --system --unit={unit_name} --collect --service-type=exec --setenv=DEBIAN_FRONTEND=noninteractive /bin/sh -c {}",
                shell_quote(&teardown)
            );

            if uninstall_dry_run_enabled() {
                exec.outcome = CommandOutcome::Applied;
                exec.status = "completed";
                exec.detail = format!("remote uninstall dry-run: would run `{command_display}`");
                return;
            }

            if let Err(err) = write_marker(marker.to_string_lossy().as_ref()) {
                exec.outcome = CommandOutcome::Ignored;
                exec.status = "failed";
                exec.detail = format!("remote uninstall marker failed: {err}");
                return;
            }

            let scheduled = Command::new("systemd-run")
                .args([
                    "--system",
                    &format!("--unit={unit_name}"),
                    "--collect",
                    "--service-type=exec",
                    "--setenv=DEBIAN_FRONTEND=noninteractive",
                    "/bin/sh",
                    "-c",
                    &teardown,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|status| status.success())
                .unwrap_or(false);

            if scheduled {
                exec.outcome = CommandOutcome::Applied;
                exec.status = "completed";
                exec.detail =
                    "remote uninstall initiated: transient purge unit scheduled (~15s)".to_string();
            } else {
                let _ = std::fs::remove_file(&marker);
                exec.outcome = CommandOutcome::Ignored;
                exec.status = "failed";
                exec.detail = "remote uninstall requires systemd-run transient unit (unavailable); manual removal required".to_string();
            }
        }
    }

    pub(super) fn apply_device_wipe(&self, payload_json: &str, exec: &mut CommandExecution) {
        let payload = parse_device_action_payload(payload_json);
        let context = format_device_action_context(&payload);

        if !mdm_action_allowed("wipe") {
            exec.outcome = CommandOutcome::Ignored;
            exec.status = "failed";
            exec.detail = format!("device wipe blocked by policy ({})", context);
            return;
        }
        let mut removed = Vec::new();
        let mut errors = Vec::new();
        let data_dir = resolve_agent_data_dir();
        let wipe_targets = [
            PathBuf::from(&self.config.offline_buffer_path),
            data_dir.join("quarantine"),
            data_dir.join("baselines.bin"),
            data_dir.join("baselines.journal"),
            data_dir.join("baselines.journal.meta"),
        ];

        for path in &wipe_targets {
            let display = path.to_string_lossy().to_string();
            match remove_path(&display) {
                Ok(()) => removed.push(display),
                Err(err) => errors.push(format!("{}: {}", display, err)),
            }
        }
        if errors.is_empty() {
            exec.detail = format!("wipe completed for {} ({})", removed.join(", "), context);
        } else if removed.is_empty() {
            exec.outcome = CommandOutcome::Ignored;
            exec.status = "failed";
            exec.detail = format!("wipe failed ({}): {}", context, errors.join("; "));
        } else {
            exec.detail = format!(
                "wipe partially completed ({}) removed=[{}] errors=[{}]",
                context,
                removed.join(", "),
                errors.join("; ")
            );
        }
    }

    pub(super) fn apply_device_retire(&mut self, payload_json: &str, exec: &mut CommandExecution) {
        let payload = parse_device_action_payload(payload_json);
        let context = format_device_action_context(&payload);

        if !mdm_action_allowed("retire") {
            exec.outcome = CommandOutcome::Ignored;
            exec.status = "failed";
            exec.detail = format!("device retire blocked by policy ({})", context);
            return;
        }
        let retire_marker = resolve_agent_data_dir().join("retired");
        if let Err(err) = write_marker(retire_marker.to_string_lossy().as_ref()) {
            exec.outcome = CommandOutcome::Ignored;
            exec.status = "failed";
            exec.detail = format!("retire marker failed ({}): {}", context, err);
            return;
        }
        self.enrolled = false;
        exec.detail = format!("device retired ({})", context);
    }

    pub(super) fn apply_device_restart(&self, payload_json: &str, exec: &mut CommandExecution) {
        let payload = parse_device_action_payload(payload_json);
        let context = format_device_action_context(&payload);

        if !mdm_action_allowed("restart") {
            exec.outcome = CommandOutcome::Ignored;
            exec.status = "failed";
            exec.detail = format!("device restart blocked by policy ({})", context);
            return;
        }

        let restart_result = {
            #[cfg(target_os = "windows")]
            {
                run_command_sequence(&[("shutdown", &["/r", "/t", "0", "/f"])])
            }

            #[cfg(target_os = "macos")]
            {
                run_command_sequence(&[("shutdown", &["-r", "now"])])
            }

            #[cfg(not(any(target_os = "windows", target_os = "macos")))]
            {
                run_command_sequence(&[("systemctl", &["reboot"]), ("shutdown", &["-r", "now"])])
            }
        };

        if let Err(err) = restart_result {
            exec.outcome = CommandOutcome::Ignored;
            exec.status = "failed";
            exec.detail = format!("restart failed ({}): {}", context, err);
        } else {
            exec.detail = format!("restart requested ({})", context);
        }
    }

    pub(super) fn apply_lost_mode(&self, payload_json: &str, exec: &mut CommandExecution) {
        let payload = parse_device_action_payload(payload_json);
        let context = format_device_action_context(&payload);
        let marker_path = resolve_agent_data_dir().join("lost_mode");

        if let Err(err) = write_marker(marker_path.to_string_lossy().as_ref()) {
            exec.outcome = CommandOutcome::Ignored;
            exec.status = "failed";
            exec.detail = format!("lost mode marker failed ({}): {}", context, err);
        } else {
            exec.detail = format!("lost mode enabled ({})", context);
        }
    }

    pub(super) fn apply_device_locate(&self, payload_json: &str, exec: &mut CommandExecution) {
        let payload = parse_locate_payload(payload_json);
        let ip = super::super::inventory::resolve_primary_ip().unwrap_or_default();
        exec.detail = if ip.is_empty() {
            format!(
                "device locate requested (no ip, high_accuracy={})",
                payload.high_accuracy
            )
        } else {
            format!(
                "device ip: {} (high_accuracy={})",
                ip, payload.high_accuracy
            )
        };
    }
}

#[cfg_attr(not(any(target_os = "linux", target_os = "windows")), allow(dead_code))]
fn uninstall_dry_run_enabled() -> bool {
    std::env::var("EGUARD_UNINSTALL_DRY_RUN")
        .ok()
        .map(|raw| {
            matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "enabled" | "on"
            )
        })
        .unwrap_or(false)
}

/// Windows: run `msiexec /x {ProductCode} EGUARD_UNINSTALL_TOKEN="<t>"` detached,
/// after a short delay so this command's ack is delivered first. The MSI's
/// deferred `CaAuthorizeUninstall` action consumes the token server-side and
/// aborts the uninstall (1603) if the token is invalid, expired or reused.
#[cfg(target_os = "windows")]
fn apply_uninstall_windows_msi(token: &str, exec: &mut CommandExecution) {
    use super::remote_uninstall::{
        is_product_code, msiexec_uninstall_args, redacted_msiexec_command,
        EGUARD_AGENT_UPGRADE_CODE, REMOTE_UNINSTALL_DELAY_SECS, REMOTE_UNINSTALL_LOG,
    };

    let Some(product_code) =
        platform_windows::installer::find_related_product_code(EGUARD_AGENT_UPGRADE_CODE)
            .filter(|code| is_product_code(code))
    else {
        exec.outcome = CommandOutcome::Ignored;
        exec.status = "failed";
        exec.detail =
            "remote uninstall requires an MSI-managed install; eGuard product code not found"
                .to_string();
        return;
    };

    let shown_command = redacted_msiexec_command(&product_code, REMOTE_UNINSTALL_LOG);
    if uninstall_dry_run_enabled() {
        exec.outcome = CommandOutcome::Applied;
        exec.status = "completed";
        exec.detail = format!("remote uninstall dry-run: would run `{shown_command}`");
        return;
    }

    let args = msiexec_uninstall_args(&product_code, token, REMOTE_UNINSTALL_LOG);
    let spawned = std::thread::Builder::new()
        .name("eguard-remote-uninstall".to_string())
        .spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(REMOTE_UNINSTALL_DELAY_SECS));
            match spawn_detached_msiexec(&args) {
                Ok(pid) => tracing::warn!(pid, command = %shown_command, "remote uninstall: msiexec started"),
                Err(err) => tracing::error!(error = %err, command = %shown_command, "remote uninstall: failed to start msiexec"),
            }
        });
    if let Err(err) = spawned {
        exec.outcome = CommandOutcome::Ignored;
        exec.status = "failed";
        exec.detail = format!("remote uninstall scheduling failed: {err}");
        return;
    }

    exec.outcome = CommandOutcome::Applied;
    exec.status = "completed";
    exec.detail = format!(
        "remote uninstall initiated: msiexec in ~{REMOTE_UNINSTALL_DELAY_SECS}s (log {REMOTE_UNINSTALL_LOG})"
    );
}

#[cfg(target_os = "windows")]
fn spawn_detached_msiexec(raw_args: &str) -> std::io::Result<u32> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    const MSIEXEC_EXE: &str = r"C:\Windows\System32\msiexec.exe";
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

    let spawn = |flags: u32| {
        let mut command = Command::new(MSIEXEC_EXE);
        super::command_utils::mark_internal_command(&mut command);
        command
            .raw_arg(raw_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(flags)
            .spawn()
            .map(|child| child.id())
    };

    let base = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
    // Breakaway fails with ERROR_ACCESS_DENIED when the service job forbids
    // it; msiexec still survives the service stop because SCM does not kill
    // child processes, so fall back to a plain detached spawn.
    spawn(base | CREATE_BREAKAWAY_FROM_JOB).or_else(|_| spawn(base))
}

#[cfg(not(target_os = "windows"))]
fn apply_uninstall_windows_msi(_token: &str, exec: &mut CommandExecution) {
    exec.outcome = CommandOutcome::Ignored;
    exec.status = "failed";
    exec.detail = "remote uninstall via MSI is only available on Windows".to_string();
}
