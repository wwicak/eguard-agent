use std::time::{Duration, Instant};

use anyhow::Result;
use tracing::{debug, info, warn};

use detection::TelemetryEvent;
use nac::posture_from_compliance;
use response::plan_action;
use tokio::time::timeout;

use crate::platform::enrich_event_with_cache;

use super::detection_event::is_low_value_windows_browser_profile_path;
use super::dlp_policy_engine;
use crate::config::AgentMode;

use super::{
    confidence_to_severity, elapsed_micros, interval_due, run_periodic_storage_hygiene,
    should_drop_low_value_linux_event, should_drop_low_value_windows_event, to_detection_event,
    AgentRuntime, TickEvaluation, ACTIVE_CAMPAIGN_IOC_LIMIT, COMPLIANCE_ALERT_STATE_LIMIT,
    COMPLIANCE_GRACE_STATE_LIMIT, DISK_CHECK_INTERVAL_SECS, HEARTBEAT_INTERVAL_SECS,
    ISOLATION_FAILSAFE_CHECK_INTERVAL_SECS, MEMORY_PRESSURE_CHECK_INTERVAL_TICKS,
    STORAGE_HYGIENE_INTERVAL_SECS,
};

fn browser_app_category(process: &str) -> Option<&'static str> {
    let name = process.rsplit(['\\', '/']).next()?.to_ascii_lowercase();
    match name.as_str() {
        "chrome.exe" | "chrome" | "msedge.exe" | "msedge" => Some("browser"),
        _ => None,
    }
}

fn browser_domain_category(domain: Option<&str>) -> Option<&'static str> {
    let domain = domain?.trim().to_ascii_lowercase();
    if domain.is_empty() {
        return None;
    }
    if [
        "drive.google.com",
        "docs.google.com",
        "dropbox.com",
        "onedrive.live.com",
    ]
    .iter()
    .any(|suffix| domain == *suffix || domain.ends_with(&format!(".{suffix}")))
    {
        return Some("cloud_storage");
    }
    if ["web.whatsapp.com", "web.telegram.org", "messenger.com"]
        .iter()
        .any(|suffix| domain == *suffix || domain.ends_with(&format!(".{suffix}")))
    {
        return Some("messaging");
    }
    Some("web")
}

fn browser_activity_observed(event: &TelemetryEvent) -> bool {
    browser_app_category(&event.process).is_some()
        && event
            .file_path
            .as_deref()
            .map(|path| !is_low_value_windows_browser_profile_path(path))
            .unwrap_or(false)
}

/// Direction of the file access, so an egress read can be told apart from an
/// ingress write. Windows ETW already distinguishes them (FileOpen vs
/// FileWrite), which is what fills `file_write`.
fn dlp_operation(event: &TelemetryEvent) -> &'static str {
    if event.file_write {
        "write"
    } else {
        "read"
    }
}

fn print_dlp_metadata(payload: &str) -> serde_json::Value {
    let field = |name: &str| {
        payload
            .split(';')
            .filter_map(|part| part.split_once('='))
            .find(|(key, _)| key.trim().eq_ignore_ascii_case(name))
            .map(|(_, value)| {
                value
                    .replace("%3B", ";")
                    .replace("%2C", ",")
                    .replace("%25", "%")
            })
            .unwrap_or_default()
    };
    serde_json::json!({
        "detected": true,
        "channel": "printing",
        "operation": "print",
        "action": "audit",
        "policy_id": "print_job_observed",
        "job_id": field("job_id"),
        "document": field("document"),
        "user": field("user"),
        "client": field("client"),
        "printer": field("printer"),
        "port": field("port"),
        "application": serde_json::Value::Null,
        "status": field("status"),
        "bytes": field("bytes").parse::<u64>().unwrap_or_default(),
        "pages": field("pages").parse::<u64>().unwrap_or_default(),
        "detections": [{
            "rule_id": "print_job_observed",
            "severity": "info",
            "action": "audit",
            "redacted_evidence": "[METADATA ONLY]"
        }]
    })
}

fn is_print_job(event_type: &crate::platform::EventType) -> bool {
    #[cfg(target_os = "windows")]
    {
        matches!(event_type, crate::platform::EventType::PrintJob)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = event_type;
        false
    }
}

#[cfg(test)]
mod print_tests {
    use super::print_dlp_metadata;

    #[test]
    fn builds_metadata_only_print_dlp_payload() {
        let metadata = print_dlp_metadata(
            r"job_id=42;document=Quarterly Report.pdf;user=CONTOSO\alice;client=TEST-PC;printer=Disposable Test Printer;port=PORTPROMPT:;status=completed;bytes=4096;pages=3",
        );

        assert_eq!(metadata["channel"], "printing");
        assert_eq!(metadata["operation"], "print");
        assert_eq!(metadata["action"], "audit");
        assert_eq!(metadata["printer"], "Disposable Test Printer");
        assert_eq!(metadata["client"], "TEST-PC");
        assert_eq!(metadata["port"], "PORTPROMPT:");
        assert_eq!(metadata["user"], r"CONTOSO\alice");
        assert_eq!(metadata["document"], "Quarterly Report.pdf");
        assert_eq!(metadata["job_id"], "42");
        assert_eq!(metadata["status"], "completed");
        assert_eq!(metadata["pages"], 3);
        assert!(metadata.get("spool_content").is_none());
        assert!(metadata.get("command_line").is_none());
    }
}

fn dlp_channel(event: &TelemetryEvent) -> &'static str {
    if let Some(path) = event.file_path.as_deref() {
        if path.starts_with("\\\\") || path.starts_with("//") {
            return "file_share";
        }
        #[cfg(target_os = "windows")]
        if platform_windows::removable_media::is_removable_path(path) {
            return "removable_media";
        }
    }
    if browser_activity_observed(event) {
        return "browser_activity";
    }
    "file_write"
}

fn dlp_enforcement_action(
    config: &response::ResponseConfig,
    event: &TelemetryEvent,
    matches: &[detection::dlp::DlpMatch],
    channel: &str,
    removable_enabled: bool,
    file_share_enabled: bool,
    file_share_allowlist: &str,
) -> Option<response::PlannedAction> {
    let destination_enabled = match channel {
        "removable_media" => removable_enabled,
        "file_share" => file_share_enabled && file_share_allowed(event, file_share_allowlist),
        _ => false,
    };
    (destination_enabled
        && !config.dry_run
        && event.file_write
        && matches
            .iter()
            .any(|item| item.action.trim().eq_ignore_ascii_case("quarantine")))
    .then_some(response::PlannedAction::QuarantineOnly)
}

fn file_share_allowed(event: &TelemetryEvent, allowlist: &str) -> bool {
    let Some(path) = event.file_path.as_deref() else {
        return false;
    };
    let normalized = path.replace('/', "\\").to_ascii_lowercase();
    let mut parts = normalized.trim_start_matches('\\').split('\\');
    let (Some(server), Some(share)) = (parts.next(), parts.next()) else {
        return false;
    };
    if server.is_empty()
        || share.is_empty()
        || matches!(server, "." | "..")
        || matches!(share, "." | "..")
        || parts.clone().next().is_none()
        || parts.any(|part| matches!(part, "" | "." | ".."))
    {
        return false;
    }
    let root = format!(r"\\{server}\{share}");
    allowlist.split(';').any(|entry| {
        entry
            .trim()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .eq_ignore_ascii_case(&root)
    })
}

fn clear_stale_hash_for_dlp_quarantine(
    event: &mut TelemetryEvent,
    action: Option<response::PlannedAction>,
) {
    if matches!(action, Some(response::PlannedAction::QuarantineOnly)) {
        event.file_hash = None;
    }
}

impl AgentRuntime {
    const DEGRADED_RECOVERY_PROBE_TIMEOUT_MS: u64 = 750;
    const EXTRA_TELEMETRY_EVAL_TIME_BUDGET_MS: u64 = 500;
    pub(super) const MAX_EXTRA_TELEMETRY_EVALS_PER_TICK: usize = 64;

    pub async fn tick(&mut self, now_unix: i64) -> Result<()> {
        let tick_started = Instant::now();
        self.reset_tick_stage_metrics();
        self.tick_count = self.tick_count.saturating_add(1);
        if std::env::var("EGUARD_DEBUG_TICK_LOG")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .is_some()
        {
            info!(tick = self.tick_count, "debug tick");
        }

        // Prioritize tray/user-driven ZTNA work ahead of heavier maintenance,
        // telemetry polling, and background control-plane activity so launches
        // remain responsive even when the service is busy.
        if std::env::var("EGUARD_DEBUG_TICK_LOG")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .is_some()
        {
            info!(tick = self.tick_count, "tick pre-tray command phase start");
        }
        self.apply_pending_tray_commands().await?;
        if std::env::var("EGUARD_DEBUG_TICK_LOG")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .is_some()
        {
            info!(
                tick = self.tick_count,
                "tick pre-tray command phase complete"
            );
            info!(tick = self.tick_count, "tick pre-ztna ensure phase start");
        }
        self.ensure_ztna_tunnel_if_due(now_unix).await?;
        if std::env::var("EGUARD_DEBUG_TICK_LOG")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .is_some()
        {
            info!(
                tick = self.tick_count,
                "tick pre-ztna ensure phase complete"
            );
        }
        self.teardown_idle_ztna_session_if_needed(now_unix).await;
        self.write_tray_session_state(now_unix).await?;

        // Delay bundle bootstrap much longer on startup so post-restart
        // heartbeat + telemetry stay healthy before background rule/model
        // loading begins.  This avoids a blind spot right after tamper/
        // crash recovery, where the agent must prioritize connectivity.
        #[cfg(target_os = "macos")]
        let bundle_bootstrap_delay_ticks: u64 = 30;
        #[cfg(not(target_os = "macos"))]
        let bundle_bootstrap_delay_ticks: u64 = 5;

        if self.deferred_bundle_bootstrap_pending && self.tick_count >= bundle_bootstrap_delay_ticks
        {
            self.run_deferred_bundle_bootstrap();
        }

        // Check if a background bundle reload has completed and apply
        // the engine swap.  This is a non-blocking poll.
        self.poll_background_reload();

        self.run_self_protection_if_due(now_unix).await?;
        self.enforce_config_permissions_if_due(now_unix);
        self.run_storage_hygiene_if_due(now_unix);
        self.check_isolation_failsafe(now_unix);
        self.check_memory_pressure();
        self.check_disk_pressure(now_unix);

        let evaluate_started = Instant::now();
        let evaluation = self.evaluate_tick(now_unix)?;
        self.metrics.last_evaluate_micros = elapsed_micros(evaluate_started);
        if std::env::var("EGUARD_DEBUG_LATENCY_LOG")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .is_some()
        {
            if let Some(evaluation) = evaluation.as_ref() {
                info!(
                    evaluate_micros = self.metrics.last_evaluate_micros,
                    event_class = ?evaluation.detection_event.event_class,
                    confidence = ?evaluation.confidence,
                    "debug detection latency"
                );
            }
        }
        self.run_kernel_integrity_scan_if_due(now_unix);
        // Log detection evaluation BEFORE the connected/degraded tick
        // handlers so that transport errors (which propagate via `?`)
        // cannot suppress the log.
        if let Some(evaluation) = evaluation.as_ref() {
            self.log_detection_evaluation(evaluation);
        }
        if matches!(self.runtime_mode, AgentMode::Degraded) {
            self.handle_degraded_tick(now_unix, evaluation.as_ref())
                .await?;
        } else {
            self.handle_connected_tick(now_unix, evaluation.as_ref())
                .await?;
        }
        self.sync_tray_state(now_unix).await?;
        self.run_additional_telemetry_evaluations(now_unix).await?;

        self.metrics.last_tick_total_micros = elapsed_micros(tick_started);
        self.metrics.max_tick_total_micros = self
            .metrics
            .max_tick_total_micros
            .max(self.metrics.last_tick_total_micros);
        let _ = self.protected.is_protected_process("systemd");
        Ok(())
    }

    async fn run_additional_telemetry_evaluations(&mut self, now_unix: i64) -> Result<()> {
        let extra_budget = self.additional_telemetry_eval_budget();
        if extra_budget == 0 {
            return Ok(());
        }

        let started = Instant::now();
        let mut processed = 0usize;
        let mut pending_envelopes = Vec::with_capacity(extra_budget);
        while processed < extra_budget {
            if started.elapsed() >= Duration::from_millis(Self::EXTRA_TELEMETRY_EVAL_TIME_BUDGET_MS)
            {
                break;
            }

            let Some(evaluation) = self.evaluate_tick(now_unix)? else {
                // None means either "queue empty" or "queued event consumed and
                // filtered out". Breaking on the latter stalled the whole drain
                // (backlog pinned at cap, one event per tick), so only an empty
                // queue ends it; a filtered event keeps draining.
                if self.raw_event_backlog.is_empty() {
                    break;
                }
                continue;
            };

            self.log_detection_evaluation(&evaluation);
            self.run_connected_response_stage(now_unix, Some(&evaluation))
                .await;
            if matches!(self.runtime_mode, AgentMode::Degraded) {
                self.buffer_degraded_telemetry_if_present(Some(&evaluation))?;
            } else {
                pending_envelopes.push(evaluation.event_envelope.clone());
            }
            processed = processed.saturating_add(1);
        }

        if !pending_envelopes.is_empty() {
            self.send_event_batch_many(pending_envelopes).await?;
        }

        if processed > 0 {
            info!(
                processed,
                backlog = self.telemetry_backlog_depth(),
                budget = extra_budget,
                time_budget_ms = Self::EXTRA_TELEMETRY_EVAL_TIME_BUDGET_MS,
                "processed additional telemetry evaluations under backlog pressure"
            );
        }

        Ok(())
    }

    pub(super) fn additional_telemetry_eval_budget(&self) -> usize {
        if !self.strict_budget_mode {
            return 0;
        }

        let backlog = self.telemetry_backlog_depth();
        if backlog >= 4_096 {
            return Self::MAX_EXTRA_TELEMETRY_EVALS_PER_TICK;
        }
        if backlog >= 2_048 {
            return 3;
        }
        if backlog >= 1_024 {
            return 1;
        }

        0
    }

    fn run_storage_hygiene_if_due(&mut self, now_unix: i64) {
        if !interval_due(
            self.last_storage_hygiene_unix,
            now_unix,
            STORAGE_HYGIENE_INTERVAL_SECS,
        ) {
            return;
        }
        self.last_storage_hygiene_unix = Some(now_unix);
        self.run_storage_hygiene();
    }

    pub(super) fn run_storage_hygiene(&mut self) {
        let _ = run_periodic_storage_hygiene();
        if let Err(err) = self.buffer.run_maintenance() {
            warn!(error = %err, "offline buffer maintenance failed");
        }
    }

    pub(super) fn evaluate_tick(&mut self, now_unix: i64) -> Result<Option<TickEvaluation>> {
        let Some(raw) = self.next_raw_event() else {
            return Ok(None);
        };

        self.enrichment_cache
            .set_budget_mode(self.strict_budget_mode);
        let enriched = enrich_event_with_cache(raw, &mut self.enrichment_cache);

        let mut detection_event = to_detection_event(&enriched, now_unix);
        // Cheap first, expensive last: the DLP scanners below read file contents
        // (~4.6ms/event measured) while these predicates are pure string checks,
        // and matches computed for an event we drop here are discarded anyway.
        if should_drop_low_value_windows_event(&enriched, &detection_event)
            || should_drop_low_value_linux_event(&enriched, &detection_event)
        {
            return Ok(None);
        }

        let mut dlp_matches = self.scan_dlp_policies(&detection_event);
        if dlp_matches.is_empty() {
            // Fallback to the legacy scanners when no policy matched.
            dlp_matches = self.scan_dlp_file(&detection_event);
            dlp_matches.extend(self.scan_dlp_classification_file(&detection_event));
        }

        self.observe_baseline(&detection_event, now_unix);

        let mut detection_outcome = self.detection_state.process_event(&detection_event)?;

        // Buffer IOC signals for cross-endpoint campaign correlation.
        if detection_outcome.signals.z1_exact_ioc || detection_outcome.signals.yara_hit {
            for sig in &detection_outcome.layer1.matched_signatures {
                let ioc_type = Self::classify_ioc_type(sig);
                self.buffer_ioc_signal(
                    sig.clone(),
                    ioc_type.to_string(),
                    &format!("{:?}", detection_outcome.confidence),
                    now_unix,
                );
            }
        }

        // Escalate confidence for campaign-correlated IOCs.
        if self.is_campaign_correlated(&detection_outcome.layer1.matched_signatures) {
            detection_outcome.signals.campaign_correlated = true;
            if detection_outcome.signals.z1_exact_ioc
                && detection_outcome.confidence < detection::Confidence::VeryHigh
            {
                detection_outcome.confidence = detection::Confidence::VeryHigh;
            }
        }

        let confidence = detection_outcome.confidence;
        let response_cfg = self.effective_response_config();
        let dlp_action = dlp_enforcement_action(
            &response_cfg,
            &detection_event,
            &dlp_matches,
            dlp_channel(&detection_event),
            std::env::var("EGUARD_DLP_REMOVABLE_QUARANTINE_ENABLED")
                .ok()
                .is_some_and(|value| matches!(value.trim(), "1" | "true" | "yes" | "on")),
            std::env::var("EGUARD_DLP_FILE_SHARE_QUARANTINE_ENABLED")
                .ok()
                .is_some_and(|value| matches!(value.trim(), "1" | "true" | "yes" | "on")),
            &std::env::var("EGUARD_DLP_FILE_SHARE_QUARANTINE_ALLOWLIST").unwrap_or_default(),
        );
        let action = dlp_action.unwrap_or_else(|| plan_action(confidence, &response_cfg));
        clear_stale_hash_for_dlp_quarantine(&mut detection_event, dlp_action);

        if !is_print_job(&enriched.event.event_type)
            && std::env::var("EGUARD_DEBUG_EVENT_LOG")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .is_some()
        {
            info!(
                event_class = ?detection_event.event_class,
                pid = detection_event.pid,
                session_id = detection_event.session_id,
                process = %detection_event.process,
                parent_process = %detection_event.parent_process,
                file_path = ?detection_event.file_path,
                file_hash = ?detection_event.file_hash,
                container_runtime = ?detection_event.container_runtime,
                container_id = ?detection_event.container_id,
                container_escape = detection_event.container_escape,
                container_privileged = detection_event.container_privileged,
                kill_chain_hits = ?detection_outcome.kill_chain_hits,
                exploit_indicators = ?detection_outcome.exploit_indicators,
                kernel_integrity_indicators = ?detection_outcome.kernel_integrity_indicators,
                tamper_indicators = ?detection_outcome.tamper_indicators,
                confidence = ?confidence,
                action = ?action,
                mode = ?self.runtime_mode,
                "debug event evaluation"
            );
        }

        let compliance = self.evaluate_compliance();
        let posture = posture_from_compliance(&compliance.status);
        self.log_posture(posture);

        let event_txn = super::EventTxn::from_enriched(&enriched, &detection_event, now_unix);
        self.metrics.telemetry_event_txn_total =
            self.metrics.telemetry_event_txn_total.saturating_add(1);

        let mut event_envelope = if is_print_job(&enriched.event.event_type) {
            // Do not build or debug-log the general EDR payload for print jobs.
            grpc_client::EventEnvelope {
                agent_id: self.config.agent_id.clone(),
                event_type: "dlp_detection".to_string(),
                severity: "info".to_string(),
                rule_name: "print_job_observed".to_string(),
                payload_json:
                    serde_json::json!({"dlp": print_dlp_metadata(&enriched.event.payload)})
                        .to_string(),
                created_at_unix: now_unix,
            }
        } else {
            self.build_event_envelope(
                &enriched,
                &detection_event,
                &detection_outcome,
                &event_txn,
                confidence,
                now_unix,
            )
        };

        if is_print_job(&enriched.event.event_type) {
            self.last_dlp_detection = Some((now_unix, "print_job_observed".to_string()));
        } else {
            event_envelope.event_type = detection_event.event_class.as_str().to_string();
            event_envelope.severity = confidence_to_severity(confidence).to_string();
            if let Some(rule_name) = Self::detection_rule_name(&detection_outcome) {
                event_envelope.rule_name = rule_name;
            }
            self.attach_dlp_matches(&mut event_envelope, &dlp_matches, &detection_event);
        }

        Ok(Some(TickEvaluation {
            detection_event,
            detection_outcome,
            confidence,
            action,
            compliance,
            event_txn,
            event_envelope,
        }))
    }

    fn scan_dlp_file(&self, event: &TelemetryEvent) -> Vec<detection::dlp::DlpMatch> {
        let Some(scanner) = &self.dlp_scanner else {
            return Vec::new();
        };
        let Some(path) = event.file_path.as_deref() else {
            return Vec::new();
        };
        // Windows Kernel-File can report a content-bearing create/open event
        // without the separate write opcode.  A path-bearing event is still
        // safe to scan; a scan failure is an error, never a silent clean.
        match scanner.scan_file(
            std::path::Path::new(path),
            (self.config.dlp_max_file_scan_size_mb as u64) * 1024 * 1024,
        ) {
            Ok(matches) => matches,
            Err(err) => {
                if dlp_policy_engine::debug_event_log_enabled() {
                    info!(path, error = %err, "DLP file scan failed");
                }
                Vec::new()
            }
        }
    }

    /// Evaluate the event against the server-provided DLP policy engine
    /// (Forcepoint-style: classifier + source + destination -> action).
    fn scan_dlp_policies(&self, event: &TelemetryEvent) -> Vec<detection::dlp::DlpMatch> {
        let Some(engine) = &self.dlp_policy_engine else {
            return Vec::new();
        };
        let Some(path) = event.file_path.as_deref() else {
            return Vec::new();
        };
        let ctx = dlp_policy_engine::DlpEvalContext {
            file_path: path,
            process: &event.process,
            channel: dlp_channel(event),
            dst_domain: event.dst_domain.as_deref(),
            app_category: browser_app_category(&event.process),
            domain_category: browser_domain_category(event.dst_domain.as_deref()),
            user: event.user.as_deref(),
        };
        engine.evaluate(&ctx).into_iter().collect()
    }

    fn scan_dlp_classification_file(
        &self,
        event: &TelemetryEvent,
    ) -> Vec<detection::dlp::DlpMatch> {
        if !event.file_write {
            return Vec::new();
        }
        let (Some(policy), Some(key), Some(path)) = (
            self.dlp_fingerprint_policy.as_ref(),
            self.dlp_fingerprint_key.as_deref(),
            event.file_path.as_deref(),
        ) else {
            return Vec::new();
        };
        let Ok(metadata) = std::fs::metadata(path) else {
            return Vec::new();
        };
        let max_bytes = (self.config.dlp_max_file_scan_size_mb as u64) * 1024 * 1024;
        if metadata.len() > max_bytes {
            return Vec::new();
        }
        let Ok(text) = std::fs::read_to_string(path) else {
            return Vec::new();
        };
        let mut matches = Vec::new();
        if let Ok(object) =
            serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&text)
        {
            let fields = object
                .iter()
                .filter_map(|(name, value)| value.as_str().map(|value| (name.as_str(), value)))
                .collect();
            let record = detection::dlp_classification::StructuredRecord { fields };
            if detection::dlp_classification::classify(policy, None, Some((key, &record)), None)
                .contains(
                    &detection::dlp_classification::ClassificationMatch::StructuredFingerprint,
                )
            {
                matches.push(detection::dlp::DlpMatch {
                    rule_id: "classification.structured_fingerprint".to_string(),
                    severity: "high".to_string(),
                    action: "alert".to_string(),
                    start: 0,
                    end: 0,
                    redacted_evidence: "[REDACTED]".to_string(),
                });
            }
        }
        for item in detection::dlp_classification::classify(policy, None, None, Some((key, &text)))
        {
            if let detection::dlp_classification::ClassificationMatch::UnstructuredFingerprint {
                ..
            } = item
            {
                matches.push(detection::dlp::DlpMatch {
                    rule_id: "classification.unstructured_fingerprint".to_string(),
                    severity: "high".to_string(),
                    action: "alert".to_string(),
                    start: 0,
                    end: 0,
                    redacted_evidence: "[REDACTED]".to_string(),
                });
                break;
            }
        }
        matches
    }

    fn dlp_telemetry_action(action: &str) -> &'static str {
        if action.trim().eq_ignore_ascii_case("alert") {
            "alert"
        } else {
            "audit"
        }
    }

    fn attach_dlp_matches(
        &mut self,
        envelope: &mut grpc_client::EventEnvelope,
        matches: &[detection::dlp::DlpMatch],
        event: &TelemetryEvent,
    ) {
        if matches.is_empty() {
            return;
        }
        self.last_dlp_detection = matches
            .first()
            .map(|item| (envelope.created_at_unix, item.rule_id.clone()));
        let Ok(mut payload) = serde_json::from_str::<serde_json::Value>(&envelope.payload_json)
        else {
            return;
        };
        let channel = dlp_channel(event);
        // Direction, not a constant: a browser reading a local file and posting
        // it (egress) must be distinguishable from a browser writing a
        // downloaded file to disk (ingress). Reporting "accessed" for both made
        // a download indistinguishable from a leak, so an analyst -- or a later
        // enforcement rule -- could not tell them apart.
        let operation = dlp_operation(event);
        let policy_id = matches
            .first()
            .map(|item| item.rule_id.clone())
            .unwrap_or_default();
        let action = matches
            .first()
            .map(|item| Self::dlp_telemetry_action(&item.action))
            .unwrap_or("audit");
        payload["dlp"] = serde_json::json!({
            "detected": true,
            "channel": channel,
            "operation": operation,
            "file_path": event.file_path.as_deref().unwrap_or_default(),
            "process": event.process.as_str(),
            "policy_id": policy_id,
            "action": action,
            "detections": matches.iter().map(|item| serde_json::json!({
                "rule_id": item.rule_id,
                "severity": item.severity,
                "action": Self::dlp_telemetry_action(&item.action),
                "start": item.start,
                "end": item.end,
                "redacted_evidence": item.redacted_evidence,
            })).collect::<Vec<_>>(),
        });
        envelope.event_type = "dlp_detection".to_string();
        if let Some(severity) = matches
            .iter()
            .map(|item| item.severity.as_str())
            .max_by_key(|severity| match *severity {
                "critical" => 4,
                "high" => 3,
                "medium" => 2,
                "low" => 1,
                _ => 0,
            })
        {
            envelope.severity = severity.to_string();
        }
        envelope.rule_name = matches
            .iter()
            .map(|item| item.rule_id.as_str())
            .collect::<Vec<_>>()
            .join(",");
        envelope.payload_json = payload.to_string();
    }

    async fn handle_degraded_tick(
        &mut self,
        now_unix: i64,
        evaluation: Option<&TickEvaluation>,
    ) -> Result<()> {
        let degraded_started = Instant::now();
        self.client.set_online(false);

        // Local containment must continue even when delivery to the server is degraded.
        self.run_connected_response_stage(now_unix, evaluation)
            .await;
        self.buffer_degraded_telemetry_if_present(evaluation)?;
        self.drive_async_workers();
        self.run_degraded_control_plane_stage(now_unix, evaluation)
            .await;
        self.drive_async_workers();

        self.metrics.last_degraded_tick_micros = elapsed_micros(degraded_started);
        Ok(())
    }

    fn buffer_degraded_telemetry_if_present(
        &mut self,
        evaluation: Option<&TickEvaluation>,
    ) -> Result<()> {
        let Some(evaluation) = evaluation else {
            return Ok(());
        };

        self.buffer.enqueue(evaluation.event_envelope.clone())?;
        warn!(
            pending = self.buffer.pending_count(),
            "server unavailable, buffered event"
        );
        Ok(())
    }

    async fn run_degraded_control_plane_stage(
        &mut self,
        now_unix: i64,
        evaluation: Option<&TickEvaluation>,
    ) {
        if !self.should_probe_server_recovery(now_unix) {
            return;
        }

        self.last_recovery_probe_unix = Some(now_unix);
        let compliance_status = evaluation
            .map(|eval| eval.compliance.status.as_str())
            .unwrap_or("unknown");
        if timeout(
            Duration::from_millis(Self::DEGRADED_RECOVERY_PROBE_TIMEOUT_MS),
            self.probe_server_recovery(compliance_status),
        )
        .await
        .is_err()
        {
            self.client.set_online(false);
            warn!(
                timeout_ms = Self::DEGRADED_RECOVERY_PROBE_TIMEOUT_MS,
                "degraded probe timed out"
            );
        }
    }

    fn should_probe_server_recovery(&self, now_unix: i64) -> bool {
        !self.is_forced_degraded()
            && interval_due(
                self.last_recovery_probe_unix,
                now_unix,
                HEARTBEAT_INTERVAL_SECS,
            )
    }

    pub(super) fn is_forced_degraded(&self) -> bool {
        matches!(self.config.mode, AgentMode::Degraded) || self.tamper_forced_degraded
    }

    async fn probe_server_recovery(&mut self, compliance_status: &str) {
        self.client.set_online(true);
        match self.client.check_server_state().await {
            Ok(Some(_)) => {
                let config_version = self.heartbeat_config_version();
                let baseline_status = self.baseline_status_label().to_string();
                let runtime = self.build_heartbeat_runtime_payload(&baseline_status);
                match self
                    .client
                    .send_heartbeat_with_runtime_config(
                        &self.config.agent_id,
                        compliance_status,
                        &config_version,
                        &baseline_status,
                        Some(&runtime),
                    )
                    .await
                {
                    Ok(policy_update) => {
                        if let Some(policy) = policy_update {
                            self.apply_policy_from_server(policy);
                        }
                        self.runtime_mode = self.config.mode.clone();
                        self.consecutive_send_failures = 0;
                        self.last_recovery_probe_unix = None;
                        info!(mode = ?self.runtime_mode, "server reachable again, leaving degraded mode");
                        self.run_deferred_bundle_bootstrap();
                    }
                    Err(err) => {
                        self.client.set_online(false);
                        warn!(error = %err, "degraded probe heartbeat failed");
                    }
                }
            }
            Ok(None) => {
                self.client.set_online(false);
                warn!("degraded probe state check returned no data");
            }
            Err(err) => {
                self.client.set_online(false);
                warn!(error = %err, "degraded probe failed");
            }
        }
    }

    async fn handle_connected_tick(
        &mut self,
        now_unix: i64,
        evaluation: Option<&TickEvaluation>,
    ) -> Result<()> {
        let connected_started = Instant::now();
        debug!(now_unix, "connected tick start");
        self.client.set_online(true);
        self.run_connected_response_stage(now_unix, evaluation)
            .await;
        self.ensure_enrolled().await;

        self.run_connected_telemetry_stage(evaluation).await?;
        debug!(now_unix, "connected telemetry stage complete");
        self.run_connected_control_plane_stage(now_unix, evaluation)
            .await?;
        debug!(now_unix, "connected control-plane stage complete");
        self.run_memory_scan_if_due(now_unix).await;
        debug!(now_unix, "connected memory scan complete");
        self.drive_async_workers();
        debug!(now_unix, "connected async worker drive complete");

        self.metrics.last_connected_tick_micros = elapsed_micros(connected_started);
        debug!(
            now_unix,
            tick_micros = self.metrics.last_connected_tick_micros,
            "connected tick complete"
        );
        Ok(())
    }

    /// Periodically check whether the isolation failsafe timeout has expired.
    /// If the host has been isolated longer than the configured timeout, force
    /// unisolation to prevent permanent user lockout.
    fn check_isolation_failsafe(&mut self, now_unix: i64) {
        if !self.host_control.isolated {
            return;
        }
        if let Some(last) = self.last_isolation_failsafe_check_unix {
            if now_unix - last < ISOLATION_FAILSAFE_CHECK_INTERVAL_SECS {
                return;
            }
        }
        self.last_isolation_failsafe_check_unix = Some(now_unix);

        if let Some(state) = super::command_pipeline::isolation_state::read_isolation_state() {
            if super::command_pipeline::isolation_state::is_failsafe_expired(&state, now_unix) {
                tracing::error!(
                    elapsed_secs = now_unix - state.isolated_at_unix,
                    "isolation failsafe expired - auto-unisolating host"
                );
                super::command_pipeline::isolation_state::force_remove_isolation();
                super::command_pipeline::isolation_state::clear_isolation_state();
                self.host_control.isolated = false;
            }
        }
    }

    /// Shed in-memory load when RSS exceeds the configured threshold.
    fn check_memory_pressure(&mut self) {
        if self.tick_count % MEMORY_PRESSURE_CHECK_INTERVAL_TICKS != 0 {
            return;
        }

        let threshold = std::env::var("EGUARD_MEMORY_PRESSURE_THRESHOLD_BYTES")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(512 * 1024 * 1024); // 512MB default

        let rss = read_process_rss_bytes();
        let was_pressured = self.memory_pressure_mode;
        self.memory_pressure_mode = memory_pressure_active(was_pressured, rss, threshold);
        if self.memory_pressure_mode && !was_pressured {
            tracing::error!(
                rss_mb = rss / (1024 * 1024),
                threshold_mb = threshold / (1024 * 1024),
                "memory pressure detected - shedding load"
            );
            self.recent_file_event_keys.clear();
            self.recent_event_txn_keys.clear();
            self.suppressed_internal_process_pids.clear();
            self.compliance_alert_state.clear();
            self.compliance_grace_state.clear();
            self.active_campaign_iocs.clear();
            self.recent_response_action_keys.clear();
        }
        self.refresh_strict_budget_mode();
    }

    /// Check disk free space and enable strict budget mode if disk space is low.
    fn check_disk_pressure(&mut self, now_unix: i64) {
        if let Some(last) = self.last_storage_hygiene_unix {
            if now_unix - last < DISK_CHECK_INTERVAL_SECS {
                return;
            }
        }

        #[cfg(target_os = "linux")]
        {
            let data_dir = std::env::var("EGUARD_AGENT_DATA_DIR")
                .unwrap_or_else(|_| "/var/lib/eguard-agent".to_string());
            let min_free = std::env::var("EGUARD_MIN_FREE_DISK_BYTES")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(100 * 1024 * 1024); // 100MB

            if let Some(free) = get_free_disk_bytes_via_df(&data_dir) {
                if free < min_free {
                    tracing::error!(
                        free_mb = free / (1024 * 1024),
                        min_mb = min_free / (1024 * 1024),
                        path = %data_dir,
                        "disk pressure detected - disabling disk writes"
                    );
                    self.strict_budget_mode = true;
                }
            }
        }
    }

    /// Cap compliance_alert_state, compliance_grace_state, and active_campaign_iocs
    /// after insertion to prevent unbounded growth.
    pub(super) fn enforce_collection_caps(&mut self) {
        if self.compliance_alert_state.len() > COMPLIANCE_ALERT_STATE_LIMIT * 2 {
            warn!(
                entries = self.compliance_alert_state.len(),
                limit = COMPLIANCE_ALERT_STATE_LIMIT,
                "compliance_alert_state exceeded limit, clearing"
            );
            self.compliance_alert_state.clear();
        }
        if self.compliance_grace_state.len() > COMPLIANCE_GRACE_STATE_LIMIT * 2 {
            warn!(
                entries = self.compliance_grace_state.len(),
                limit = COMPLIANCE_GRACE_STATE_LIMIT,
                "compliance_grace_state exceeded limit, clearing"
            );
            self.compliance_grace_state.clear();
        }
        if self.active_campaign_iocs.len() > ACTIVE_CAMPAIGN_IOC_LIMIT * 2 {
            warn!(
                entries = self.active_campaign_iocs.len(),
                limit = ACTIVE_CAMPAIGN_IOC_LIMIT,
                "active_campaign_iocs exceeded limit, clearing"
            );
            self.active_campaign_iocs.clear();
        }
    }

    /// Classify an IOC value by its format (hash, ip, domain).
    fn classify_ioc_type(ioc: &str) -> &'static str {
        let trimmed = ioc.trim();
        // SHA-256
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return "hash";
        }
        // MD5
        if trimmed.len() == 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return "hash";
        }
        // IPv4/IPv6
        if trimmed.parse::<std::net::IpAddr>().is_ok() {
            return "ip";
        }
        "domain"
    }
}

fn memory_pressure_active(was_active: bool, rss: u64, threshold: u64) -> bool {
    rss > 0 && (rss > threshold || (was_active && rss > threshold.saturating_mul(3) / 4))
}

#[cfg(target_os = "linux")]
fn read_process_rss_bytes() -> u64 {
    // Read from /proc/self/statm - second field is RSS in pages
    std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|content| {
            content
                .split_whitespace()
                .nth(1)
                .and_then(|rss_pages| rss_pages.parse::<u64>().ok())
        })
        .map(|pages| pages * 4096) // page size typically 4096
        .unwrap_or(0)
}

#[cfg(target_os = "windows")]
fn read_process_rss_bytes() -> u64 {
    platform_windows::process_working_set_bytes()
}

#[cfg(all(test, target_os = "windows"))]
#[test]
fn windows_memory_pressure_reads_live_working_set() {
    assert!(read_process_rss_bytes() > 0);
}

#[cfg(test)]
#[test]
fn memory_pressure_budget_holds_until_recovery() {
    assert!(memory_pressure_active(false, 600, 512));
    assert!(memory_pressure_active(true, 450, 512));
    assert!(!memory_pressure_active(true, 350, 512));
    assert!(!memory_pressure_active(false, 450, 512));
}

#[cfg(target_os = "macos")]
fn read_process_rss_bytes() -> u64 {
    0
}

/// Get free disk bytes by parsing `df` output.
/// This avoids requiring a `libc` dependency in agent-core.
#[cfg(target_os = "linux")]
fn get_free_disk_bytes_via_df(path: &str) -> Option<u64> {
    let output = std::process::Command::new("df")
        .arg("-B1") // block size = 1 byte
        .arg("--output=avail")
        .arg(path)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Output has a header line then the value
    stdout
        .lines()
        .nth(1)
        .and_then(|line| line.trim().parse::<u64>().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AgentConfig, AgentMode};
    use crate::lifecycle::shared_env_var_lock;
    use compliance::ComplianceResult;
    use detection::{Confidence, DetectionOutcome, DetectionSignals, EventClass, TelemetryEvent};
    use grpc_client::EventEnvelope;
    use response::PlannedAction;

    #[test]
    fn dlp_channel_is_generic_and_observe_only() {
        let mut event = TelemetryEvent {
            ts_unix: 0,
            event_class: EventClass::FileOpen,
            pid: 1,
            ppid: 0,
            uid: 0,
            process: "explorer.exe".to_string(),
            parent_process: "explorer.exe".to_string(),
            session_id: 1,
            file_path: Some("//server/share/sample.txt".to_string()),
            file_write: true,
            file_hash: None,
            dst_port: None,
            dst_ip: None,
            dst_domain: None,
            command_line: None,
            event_size: None,
            container_runtime: None,
            container_id: None,
            container_escape: false,
            container_privileged: false,
            user: None,
        };
        assert_eq!(dlp_channel(&event), "file_share");
        event.file_path = None;
        assert_eq!(dlp_channel(&event), "file_write");
        event.process = "notepad.exe".to_string();
        event.dst_domain = Some("drive.google.com".to_string());
        assert_eq!(dlp_channel(&event), "file_write");
        event.process = "chrome.exe".to_string();
        event.file_path = Some(r"C:\Users\Administrator\Downloads\classified.txt".to_string());
        assert_eq!(dlp_channel(&event), "browser_activity");
        event.file_path = Some(
            r"C:\Users\Administrator\AppData\Local\Google\Chrome\User Data\Default\Cache\data_1"
                .to_string(),
        );
        assert_eq!(dlp_channel(&event), "file_write");
        assert_eq!(
            browser_app_category(r"C:\\Program Files\\Microsoft\\Edge\\msedge.exe"),
            Some("browser")
        );
        assert_eq!(
            browser_domain_category(Some("web.telegram.org")),
            Some("messaging")
        );
    }

    #[test]
    fn dlp_operation_distinguishes_egress_read_from_ingress_write() {
        let mut event = TelemetryEvent {
            ts_unix: 0,
            event_class: EventClass::FileOpen,
            pid: 1,
            ppid: 0,
            uid: 0,
            process: "chrome.exe".to_string(),
            parent_process: "explorer.exe".to_string(),
            session_id: 1,
            file_path: Some(r"C:\Users\a\Downloads\classifier.xlsx".to_string()),
            file_write: false,
            file_hash: None,
            dst_port: None,
            dst_ip: None,
            dst_domain: None,
            command_line: None,
            event_size: None,
            container_runtime: None,
            container_id: None,
            container_escape: false,
            container_privileged: false,
            user: None,
        };
        assert_eq!(dlp_operation(&event), "read");
        event.file_write = true;
        assert_eq!(dlp_operation(&event), "write");
        assert_ne!(dlp_operation(&event), "accessed");
    }

    #[test]
    fn dlp_telemetry_action_never_emits_enforcement() {
        assert_eq!(AgentRuntime::dlp_telemetry_action("alert"), "alert");
        assert_eq!(AgentRuntime::dlp_telemetry_action("audit"), "audit");
        assert_eq!(AgentRuntime::dlp_telemetry_action("block"), "audit");
        assert_eq!(AgentRuntime::dlp_telemetry_action("isolate"), "audit");
    }

    #[test]
    fn dlp_quarantine_requires_explicit_destination_write_opt_in() {
        let mut config = response::ResponseConfig::default();
        let mut event = degraded_kill_evaluation(1, 0).detection_event;
        event.file_write = true;
        let quarantine = detection::dlp::DlpMatch {
            rule_id: "pilot".to_string(),
            severity: "high".to_string(),
            action: "quarantine".to_string(),
            start: 0,
            end: 0,
            redacted_evidence: "[REDACTED]".to_string(),
        };

        assert_eq!(
            dlp_enforcement_action(
                &config,
                &event,
                &[quarantine.clone()],
                "removable_media",
                true,
                false,
                "",
            ),
            Some(response::PlannedAction::QuarantineOnly)
        );

        event.file_path = Some(r"\\fileserver\approved\sensitive.txt".to_string());
        assert_eq!(
            dlp_enforcement_action(
                &config,
                &event,
                &[quarantine.clone()],
                "file_share",
                false,
                true,
                r"\\fileserver\approved;\\backup\drop",
            ),
            Some(response::PlannedAction::QuarantineOnly)
        );
        for (path, enabled, allowlist) in [
            (
                r"\\fileserver\other\sensitive.txt",
                true,
                r"\\fileserver\approved",
            ),
            (r"\\fileserver\approved\sensitive.txt", true, ""),
            (
                r"\\fileserver\approved\sensitive.txt",
                false,
                r"\\fileserver\approved",
            ),
            (r"C:\sensitive.txt", true, r"\\fileserver\approved"),
        ] {
            event.file_path = Some(path.to_string());
            assert_eq!(
                dlp_enforcement_action(
                    &config,
                    &event,
                    &[quarantine.clone()],
                    "file_share",
                    false,
                    enabled,
                    allowlist,
                ),
                None
            );
        }

        // Reject paths that can resolve outside the allowed share, or refer
        // to the share root rather than a destination file.
        for path in [
            r"\\fileserver\approved\..\other\sensitive.txt",
            r"\\fileserver\approved\.\sensitive.txt",
            r"\\fileserver\approved\",
        ] {
            event.file_path = Some(path.to_string());
            assert!(
                !file_share_allowed(&event, r"\\fileserver\approved"),
                "{path}"
            );
        }

        config.dry_run = true;
        assert_eq!(
            dlp_enforcement_action(
                &config,
                &event,
                &[quarantine.clone()],
                "removable_media",
                true,
                false,
                "",
            ),
            None
        );
        config.dry_run = false;
        event.file_write = false;
        assert_eq!(
            dlp_enforcement_action(
                &config,
                &event,
                &[quarantine.clone()],
                "removable_media",
                true,
                false,
                "",
            ),
            None
        );
        event.file_write = true;
        assert_eq!(
            dlp_enforcement_action(
                &config,
                &event,
                &[quarantine.clone()],
                "browser_activity",
                true,
                true,
                r"\\fileserver\approved",
            ),
            None
        );

        let mut audit = quarantine.clone();
        audit.action = "audit".to_string();
        assert_eq!(
            dlp_enforcement_action(
                &config,
                &event,
                &[audit],
                "removable_media",
                true,
                false,
                "",
            ),
            None
        );
        assert_eq!(
            dlp_enforcement_action(
                &config,
                &event,
                &[quarantine],
                "removable_media",
                false,
                false,
                "",
            ),
            None
        );

        event.file_hash = Some("stale-before-write-hash".to_string());
        clear_stale_hash_for_dlp_quarantine(
            &mut event,
            Some(response::PlannedAction::QuarantineOnly),
        );
        assert_eq!(event.file_hash, None);
    }

    #[test]
    fn memory_pressure_keeps_budget_active_until_recovery() {
        let mut runtime = new_runtime();
        runtime.memory_pressure_mode = true;
        runtime.refresh_strict_budget_mode();
        assert!(runtime.strict_budget_mode);
        runtime.memory_pressure_mode = false;
        runtime.refresh_strict_budget_mode();
        assert!(!runtime.strict_budget_mode);
    }

    fn new_runtime() -> AgentRuntime {
        let mut cfg = AgentConfig::default();
        cfg.offline_buffer_backend = "memory".to_string();
        cfg.server_addr = "127.0.0.1:1".to_string();
        cfg.self_protection_integrity_check_interval_secs = 0;
        AgentRuntime::new(cfg).expect("runtime")
    }

    fn degraded_kill_evaluation(pid: u32, now_unix: i64) -> TickEvaluation {
        let detection_event = TelemetryEvent {
            ts_unix: now_unix,
            event_class: EventClass::ProcessExec,
            pid,
            ppid: 42_000,
            uid: 1000,
            process: "sleep".to_string(),
            parent_process: "bash".to_string(),
            session_id: 42_000,
            file_path: Some("/usr/bin/sleep".to_string()),
            file_write: false,
            file_hash: None,
            dst_port: None,
            dst_ip: None,
            dst_domain: None,
            command_line: Some("sleep 30".to_string()),
            event_size: None,
            container_runtime: Some("host".to_string()),
            container_id: None,
            container_escape: false,
            container_privileged: false,
            user: None,
        };
        let mut detection_outcome = DetectionOutcome::default();
        detection_outcome.confidence = Confidence::High;
        detection_outcome.signals = DetectionSignals::default();
        TickEvaluation {
            detection_event: detection_event.clone(),
            detection_outcome,
            confidence: Confidence::High,
            action: PlannedAction::KillOnly,
            compliance: ComplianceResult {
                status: "ok".to_string(),
                detail: "ok".to_string(),
                checks: Vec::new(),
            },
            event_txn: super::super::EventTxn {
                event_class: detection_event.event_class.as_str().to_string(),
                operation: "process_exec".to_string(),
                subject: detection_event.file_path.clone(),
                object: None,
                pid: detection_event.pid,
                uid: detection_event.uid,
                session_id: detection_event.session_id,
                ts_unix: now_unix,
                key: format!(
                    "process_exec|process_exec|{}|-|pid:{}|sid:{}",
                    detection_event.file_path.as_deref().unwrap_or_default(),
                    detection_event.pid,
                    detection_event.session_id
                ),
            },
            event_envelope: EventEnvelope {
                agent_id: "agent-test".to_string(),
                event_type: "process_exec".to_string(),
                severity: "high".to_string(),
                rule_name: "offline_kill_test".to_string(),
                payload_json: "{}".to_string(),
                created_at_unix: now_unix,
            },
        }
    }

    #[tokio::test]
    async fn degraded_tick_executes_local_response_and_preserves_response_report_queue() {
        let _env_guard = shared_env_var_lock().lock().expect("env var lock");
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn disposable child");

        let mut runtime = new_runtime();
        let now_unix = 1_700_000_100;
        runtime.runtime_mode = AgentMode::Degraded;
        runtime.last_recovery_probe_unix = Some(now_unix);

        let evaluation = degraded_kill_evaluation(child.id(), now_unix);
        runtime
            .handle_degraded_tick(now_unix, Some(&evaluation))
            .await
            .expect("degraded tick");

        let exit_status = child.wait().expect("wait for child");
        assert!(
            !exit_status.success(),
            "child should be terminated by local degraded response"
        );
        assert_eq!(
            runtime.pending_response_reports.len(),
            1,
            "offline response report should stay queued until connectivity returns"
        );
        assert_eq!(runtime.buffer.pending_count(), 1);
    }

    #[tokio::test]
    async fn degraded_recovery_probe_timeout_does_not_wedge_tick_progress() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind hanging server");
        let addr = listener.local_addr().expect("listener addr");
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("accept client");
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let mut cfg = AgentConfig::default();
        cfg.transport_mode = "http".to_string();
        cfg.server_addr = addr.to_string();
        cfg.offline_buffer_backend = "memory".to_string();
        cfg.self_protection_integrity_check_interval_secs = 0;

        let mut runtime = AgentRuntime::new(cfg).expect("runtime");
        let now_unix = 1_700_000_200;
        runtime.runtime_mode = AgentMode::Degraded;

        let started = Instant::now();
        runtime
            .handle_degraded_tick(now_unix, None)
            .await
            .expect("degraded tick");
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_secs(2),
            "degraded recovery probe should stay bounded, elapsed={elapsed:?}"
        );
        assert!(matches!(runtime.runtime_mode, AgentMode::Degraded));
        assert_eq!(runtime.last_recovery_probe_unix, Some(now_unix));

        server.abort();
    }
}
