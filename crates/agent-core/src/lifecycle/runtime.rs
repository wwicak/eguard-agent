use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::Path;

use anyhow::Result;
use tracing::{info, warn};

use crate::platform::{EbpfEngine, EbpfStats, EnrichmentCache, RawEvent};
use baseline::BaselineStore;
use compliance::{CompliancePolicy, ComplianceResult, RemediationOutcome};
use grpc_client::{
    Client as GrpcClient, CommandEnvelope, EventBuffer, IocSignal, TlsConfig, TransportMode,
};
use response::{AutoIsolationState, HostControlState, KillRateLimiter, ProtectedList};

use super::circuit_breaker::{CircuitBreaker, BREAKER_MAX_BLAST_UNITS};
use super::dlp_policy_engine;
use super::feature_policy::{
    DeceptionPolicyConfig, FimPolicyConfig, HuntingPolicyConfig, UsbPolicyConfig,
    ZeroTrustPolicyConfig,
};
use super::response_playbook::PlaybookEngine;
use super::rule_bundle_verify;
use self_protect::SelfProtectEngine;
#[cfg(target_os = "linux")]
use self_protect::{apply_linux_hardening, LinuxHardeningConfig};
use tokio::task::JoinSet;
use ztna::{TunnelClient, TunnelClientConfig};

use crate::config::{AgentConfig, AgentMode};
use crate::detection_state::SharedDetectionState;

fn load_dlp_scanner(config: &AgentConfig) -> Option<detection::dlp::DlpScanner> {
    if !config.dlp_enabled {
        return None;
    }
    if config.dlp_rules_path.trim().is_empty() {
        return detection::dlp::DlpScanner::from_json(include_str!(
            "../../../../dlp/rules/indonesia.json"
        ))
        .ok();
    }
    if let Err(err) = verify_dlp_artifact(Path::new(&config.dlp_rules_path)) {
        warn!(error = %err, path = %config.dlp_rules_path, "DLP rule pack integrity verification failed; keeping DLP disabled");
        return None;
    }
    let raw = match std::fs::read_to_string(&config.dlp_rules_path) {
        Ok(raw) => raw,
        Err(err) => {
            warn!(error = %err, path = %config.dlp_rules_path, "DLP rule pack unavailable; keeping DLP disabled");
            return None;
        }
    };
    match detection::dlp::DlpScanner::from_json(&raw) {
        Ok(scanner) => Some(scanner),
        Err(err) => {
            warn!(error = %err, path = %config.dlp_rules_path, "DLP rule pack invalid; keeping DLP disabled");
            None
        }
    }
}

fn verify_dlp_artifact(path: &Path) -> Result<(), String> {
    let Some(manifest_path) = (0..=3).find_map(|depth| {
        let mut directory = path.parent()?;
        for _ in 0..depth {
            directory = directory.parent()?;
        }
        let candidate = directory.join("manifest.json");
        candidate.is_file().then_some(candidate)
    }) else {
        return Ok(());
    };

    let manifest: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&manifest_path)
            .map_err(|err| format!("read DLP manifest {}: {err}", manifest_path.display()))?,
    )
    .map_err(|err| format!("parse DLP manifest {}: {err}", manifest_path.display()))?;
    if manifest.get("bundle_type").and_then(|value| value.as_str()) != Some("eguard-dlp-rules") {
        return Err(format!(
            "unsupported DLP manifest bundle type: {}",
            manifest_path.display()
        ));
    }

    if manifest.get("signed").and_then(|value| value.as_bool()) == Some(true) {
        let signature_path = rule_bundle_verify::resolve_bundle_signature_path(&manifest_path)
            .ok_or_else(|| {
                format!(
                    "signed DLP manifest signature not found: {}",
                    manifest_path.display()
                )
            })?;
        let public_key = rule_bundle_verify::resolve_rule_bundle_public_key()
            .ok_or_else(|| "signed DLP manifest public key is not configured".to_string())?;
        rule_bundle_verify::verify_bundle_signature_with_material(
            &manifest_path,
            &signature_path,
            public_key,
        )?;
    }

    let root = manifest_path
        .parent()
        .ok_or_else(|| "DLP manifest has no parent".to_string())?;
    let relative = path
        .strip_prefix(root)
        .map_err(|_| format!("DLP artifact is outside manifest root: {}", path.display()))?;
    let relative_key = relative.to_string_lossy().replace('\\', "/");
    let expected = manifest
        .get("files")
        .and_then(|files| files.get(&relative_key))
        .and_then(|value| value.as_str())
        .ok_or_else(|| format!("DLP artifact is not listed in manifest: {relative_key}"))?;
    let expected = expected
        .strip_prefix("sha256:")
        .ok_or_else(|| format!("DLP manifest hash missing sha256 prefix: {relative_key}"))?;
    let actual = sha256_file_hex(path)?;
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(format!("DLP manifest sha256 mismatch for {relative_key}"));
    }
    Ok(())
}

fn sha256_file_hex(path: &Path) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).map_err(|err| format!("read {}: {err}", path.display()))?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn load_dlp_fingerprint_policy(
    config: &AgentConfig,
) -> Option<(detection::dlp_classification::ClassificationPolicy, Vec<u8>)> {
    if !config.dlp_enabled
        || config.dlp_fingerprint_pack_path.trim().is_empty()
        || config.dlp_fingerprint_key_path.trim().is_empty()
    {
        tracing::debug!(
            dlp_enabled = config.dlp_enabled,
            pack_path = %config.dlp_fingerprint_pack_path,
            key_path = %config.dlp_fingerprint_key_path,
            "load_dlp_fingerprint_policy: skipped (disabled or paths empty)"
        );
        return None;
    }
    if let Err(err) = verify_dlp_artifact(Path::new(&config.dlp_fingerprint_pack_path)) {
        tracing::warn!(
            error = %err,
            path = %config.dlp_fingerprint_pack_path,
            "DLP fingerprint pack integrity verification failed; keeping DLP disabled"
        );
        return None;
    }
    if let Err(err) = verify_dlp_artifact(Path::new(&config.dlp_fingerprint_key_path)) {
        tracing::warn!(
            error = %err,
            path = %config.dlp_fingerprint_key_path,
            "DLP fingerprint key integrity verification failed; keeping DLP disabled"
        );
        return None;
    }
    let raw = std::fs::read_to_string(&config.dlp_fingerprint_pack_path).ok()?;
    tracing::debug!(
        pack_path = %config.dlp_fingerprint_pack_path,
        bytes = raw.len(),
        "load_dlp_fingerprint_policy: read pack file OK"
    );
    let pack = detection::dlp_classification::FingerprintPack::from_json(&raw).ok()?;
    tracing::debug!("load_dlp_fingerprint_policy: from_json OK");
    let key = std::fs::read(&config.dlp_fingerprint_key_path).ok()?;
    tracing::debug!(
        key_path = %config.dlp_fingerprint_key_path,
        key_len = key.len(),
        "load_dlp_fingerprint_policy: read key OK"
    );
    if key.is_empty() || key.len() > 4_096 {
        tracing::warn!(
            key_len = key.len(),
            "load_dlp_fingerprint_policy: key size invalid"
        );
        return None;
    }
    tracing::info!(
        key_id = %pack.key_id,
        "load_dlp_fingerprint_policy: loaded successfully"
    );
    Some((pack.policy(), key))
}

impl AgentRuntime {
    pub(super) fn reload_dlp_scanner(&mut self) {
        if !self.config.dlp_enabled {
            self.dlp_scanner = None;
            self.dlp_fingerprint_policy = None;
            self.dlp_fingerprint_key = None;
            return;
        }
        match load_dlp_scanner(&self.config) {
            Some(scanner) => {
                self.dlp_scanner = Some(scanner);
                info!(path = %self.config.dlp_rules_path, "DLP rule pack reloaded");
            }
            None => {
                warn!(path = %self.config.dlp_rules_path, "DLP rule pack rejected; keeping previous scanner")
            }
        }
        if self.config.dlp_fingerprint_pack_path.trim().is_empty()
            && self.config.dlp_fingerprint_key_path.trim().is_empty()
        {
            self.dlp_fingerprint_policy = None;
            self.dlp_fingerprint_key = None;
        } else if let Some((policy, key)) = load_dlp_fingerprint_policy(&self.config) {
            self.dlp_fingerprint_policy = Some(policy);
            self.dlp_fingerprint_key = Some(key);
            info!(path = %self.config.dlp_fingerprint_pack_path, "DLP fingerprint pack reloaded");
        } else {
            warn!(path = %self.config.dlp_fingerprint_pack_path, "DLP fingerprint pack rejected; keeping previous policy");
        }
    }
}

use super::{
    build_ransomware_policy, derive_runtime_mode, host_is_low_memory, init_ebpf_engine,
    linux_host_mem_total_bytes, load_baseline_store, load_bundle_full, load_compliance_policy,
    resolve_detection_shard_count, runtime_mode_label, seed_anomaly_baselines, AsyncWorkerResult,
    DegradedCause, PendingCommand, PendingControlPlaneSend, PendingControlPlaneTask,
    PendingResponseAction, PendingResponseReport, ReloadReport, RuntimeMetrics,
    RuntimeObservabilitySnapshot,
};

/// Result of a background bundle reload thread.
pub struct BackgroundReloadResult {
    pub version: String,
    pub bundle_path: String,
    pub engines: Vec<detection::DetectionEngine>,
    pub report: ReloadReport,
}

pub struct AgentRuntime {
    pub(super) config: AgentConfig,
    pub(super) buffer: EventBuffer,
    pub(super) detection_state: SharedDetectionState,
    pub(super) protected: ProtectedList,
    pub(super) limiter: KillRateLimiter,
    pub(super) quarantine_limiter: KillRateLimiter,
    pub(super) breaker: CircuitBreaker,
    pub(super) compliance_policy: CompliancePolicy,
    pub(super) compliance_policy_id: String,
    pub(super) compliance_policy_version: String,
    pub(super) compliance_policy_hash: String,
    pub(super) compliance_policy_schema_version: String,
    pub(super) compliance_policy_signature: String,
    pub(super) compliance_grace_state: HashMap<String, i64>,
    pub(super) baseline_store: BaselineStore,
    pub(super) ebpf_engine: EbpfEngine,
    pub(super) enrichment_cache: EnrichmentCache,
    pub(super) client: GrpcClient,
    pub(super) self_protect_engine: SelfProtectEngine,
    pub(super) tick_count: u64,
    pub(super) runtime_mode: AgentMode,
    pub(super) last_ebpf_stats: EbpfStats,
    pub(super) recent_ebpf_drops: u64,
    pub(super) raw_event_backlog: VecDeque<RawEvent>,
    pub(super) raw_event_backlog_cap: usize,
    pub(super) raw_event_ingest_cap: usize,
    pub(super) recent_file_event_keys: HashMap<String, u64>,
    pub(super) file_event_coalesce_window_ns: u64,
    pub(super) event_txn_coalesce_window_ns: u64,
    pub(super) recent_event_txn_keys: HashMap<String, u64>,
    pub(super) suppressed_internal_process_pids: HashMap<u32, u64>,
    pub(super) file_event_coalesce_key_limit: usize,
    pub(super) event_txn_coalesce_key_limit: usize,
    pub(super) strict_budget_mode: bool,
    pub(super) memory_pressure_mode: bool,
    pub(super) strict_budget_pending_threshold: usize,
    pub(super) strict_budget_raw_backlog_threshold: usize,
    pub(super) expensive_check_excluded_paths: Vec<String>,
    pub(super) expensive_check_excluded_processes: Vec<String>,
    pub(super) consecutive_send_failures: u32,
    pub(super) last_self_protect_check_unix: Option<i64>,
    pub(super) last_config_permission_check_unix: Option<i64>,
    pub(super) last_heartbeat_attempt_unix: Option<i64>,
    pub(super) last_compliance_attempt_unix: Option<i64>,
    pub(super) last_compliance_checked_unix: Option<i64>,
    pub(super) last_compliance_result: Option<ComplianceResult>,
    pub(super) last_compliance_remediations: HashMap<String, RemediationOutcome>,
    pub(super) compliance_alert_state: HashMap<String, i64>,
    pub(super) last_policy_fetch_unix: Option<i64>,
    pub(super) last_inventory_attempt_unix: Option<i64>,
    pub(super) last_command_fetch_attempt_unix: Option<i64>,
    pub(super) last_threat_intel_refresh_unix: Option<i64>,
    pub(super) last_baseline_save_unix: Option<i64>,
    pub(super) last_baseline_upload_unix: Option<i64>,
    pub(super) last_fleet_baseline_fetch_unix: Option<i64>,
    pub(super) baseline_upload_enabled: bool,
    pub(super) fim_policy: FimPolicyConfig,
    pub(super) usb_policy: UsbPolicyConfig,
    pub(super) deception_policy: DeceptionPolicyConfig,
    pub(super) hunting_policy: HuntingPolicyConfig,
    pub(super) zero_trust_policy: ZeroTrustPolicyConfig,
    pub(super) dlp_scanner: Option<detection::dlp::DlpScanner>,
    pub(super) dlp_fingerprint_policy: Option<detection::dlp_classification::ClassificationPolicy>,
    pub(super) dlp_fingerprint_key: Option<Vec<u8>>,
    pub(super) dlp_policy_engine: Option<dlp_policy_engine::DlpPolicyEngine>,
    pub(super) last_dlp_detection: Option<(i64, String)>,
    pub(super) fleet_seed_enabled: bool,
    pub(super) baseline_upload_canary_percent: u8,
    pub(super) fleet_seed_canary_percent: u8,
    pub(super) last_recovery_probe_unix: Option<i64>,
    pub(super) last_memory_scan_unix: Option<i64>,
    pub(super) last_kernel_integrity_scan_unix: Option<i64>,
    pub(super) tamper_forced_degraded: bool,
    pub(super) last_logged_posture: Option<nac::Posture>,
    pub(super) enrolled: bool,
    pub(super) last_enrollment_attempt_unix: Option<i64>,
    pub(super) enrollment_backoff_secs: i64,
    pub(super) latest_threat_version: Option<String>,
    pub(super) threat_intel_version_floor: Option<String>,
    pub(super) latest_threat_published_at_unix: Option<i64>,
    pub(super) latest_custom_rule_hash: Option<String>,
    pub(super) last_reload_report: Option<ReloadReport>,
    pub(super) metrics: RuntimeMetrics,
    pub(super) host_control: HostControlState,
    pub(super) auto_isolation_state: AutoIsolationState,
    pub(super) ioc_signal_buffer: Vec<IocSignal>,
    pub(super) last_ioc_signal_upload_unix: Option<i64>,
    pub(super) last_campaign_fetch_unix: Option<i64>,
    pub(super) last_storage_hygiene_unix: Option<i64>,
    pub(super) last_isolation_failsafe_check_unix: Option<i64>,
    pub(super) active_campaign_iocs: std::collections::HashSet<String>,
    pub(super) playbook_engine: PlaybookEngine,
    pub(super) dirty_baseline_keys: BTreeSet<String>,
    pub(super) pending_control_plane_tasks: VecDeque<PendingControlPlaneTask>,
    pub(super) pending_control_plane_sends: VecDeque<PendingControlPlaneSend>,
    pub(super) completed_command_ids: VecDeque<String>,
    pub(super) pending_commands: VecDeque<PendingCommand>,
    pub(super) pending_response_actions: VecDeque<PendingResponseAction>,
    pub(super) response_action_dedupe_window_secs: i64,
    pub(super) response_action_dedupe_key_limit: usize,
    pub(super) recent_response_action_keys: HashMap<String, i64>,
    pub(super) pending_response_reports: VecDeque<PendingResponseReport>,
    pub(super) control_plane_send_tasks: JoinSet<AsyncWorkerResult>,
    pub(super) response_report_tasks: JoinSet<AsyncWorkerResult>,
    /// macOS: defer bundle bootstrap until after the first successful heartbeat
    /// so that the heavy extraction + compilation doesn't starve connectivity.
    pub(super) deferred_bundle_bootstrap_pending: bool,
    /// Receiver for a background bundle reload.  When the heavy
    /// `load_bundle_full` work finishes on a dedicated OS thread, the
    /// result is sent here so the tick loop can apply the lightweight
    /// engine swap without blocking heartbeat / telemetry.
    pub(super) background_reload_rx: Option<std::sync::mpsc::Receiver<BackgroundReloadResult>>,
    /// Concurrent ZTNA sessions keyed by app_id, sharing one WireGuard tunnel.
    pub(super) ztna_sessions: super::ztna_sessions::ZtnaSessionTable,
    pub(super) ztna_client: Option<TunnelClient>,
    pub(super) ztna_last_outcome: Option<String>,
    pub(super) tray_bookmark_refresh_pending: bool,
    /// Last time local ZTNA sessions were compared with the controller list.
    pub(super) ztna_controller_reconcile_at: Option<i64>,
}

impl AgentRuntime {
    pub fn new(config: AgentConfig) -> Result<Self> {
        if let Some(bundle_public_key) = config
            .detection_bundle_public_key
            .as_deref()
            .map(str::trim)
            .filter(|key| key.len() == 64)
        {
            #[allow(unused_unsafe)]
            unsafe {
                std::env::set_var("EGUARD_RULE_BUNDLE_PUBKEY", bundle_public_key);
            }
        }

        let host_mem_total_bytes = linux_host_mem_total_bytes();
        let low_memory_host = host_is_low_memory(host_mem_total_bytes);
        let detection_shards = resolve_detection_shard_count();
        let bundle_path = config.detection_bundle_path.clone();
        let ransomware_policy = build_ransomware_policy(&config);
        let detection_sources =
            super::detection_bootstrap::DetectionSourcePaths::from_config(&config);
        let shard_builder = move || {
            let mut engine =
                super::detection_bootstrap::build_detection_engine_with_ransomware_policy(
                    ransomware_policy.clone(),
                    &detection_sources,
                );
            if !bundle_path.is_empty() {
                load_bundle_full(&mut engine, &bundle_path);
            }
            engine
        };
        let detection_state = SharedDetectionState::new_with_shards(
            shard_builder(),
            None,
            detection_shards,
            shard_builder,
        );
        info!(detection_shards, "initialized detection shard pool");
        let mut baseline_store = load_baseline_store()?;
        baseline_store.configure_windows(
            config.baseline_learning_period_days,
            config.baseline_stale_after_days,
        );
        let max_baseline_profiles = std::env::var("EGUARD_BASELINE_MAX_PROFILES")
            .ok()
            .and_then(|raw| raw.trim().parse::<usize>().ok())
            .unwrap_or(4096);
        baseline_store.configure_limits(max_baseline_profiles);

        let baseline_upload_enabled = parse_runtime_flag("EGUARD_BASELINE_UPLOAD_ENABLED", true);
        let fleet_seed_enabled = parse_runtime_flag("EGUARD_FLEET_SEED_ENABLED", true);
        let baseline_upload_canary_percent =
            parse_percentage_env("EGUARD_BASELINE_UPLOAD_CANARY_PERCENT", 100);
        let fleet_seed_canary_percent =
            parse_percentage_env("EGUARD_FLEET_SEED_CANARY_PERCENT", 100);

        let dirty_baseline_keys = baseline_store
            .baselines
            .keys()
            .map(|key| format!("{}:{}", key.comm, key.parent_comm))
            .collect::<BTreeSet<_>>();
        seed_anomaly_baselines(&detection_state, &baseline_store)?;
        let compliance_policy = load_compliance_policy();
        let compliance_policy_id = compliance_policy
            .policy_id
            .clone()
            .filter(|val| !val.trim().is_empty())
            .or_else(|| {
                std::env::var("EGUARD_POLICY_ID")
                    .ok()
                    .filter(|val| !val.trim().is_empty())
            })
            .unwrap_or_else(|| "default".to_string());
        let compliance_policy_version = compliance_policy.version.clone().unwrap_or_default();
        let compliance_policy_hash = compliance_policy.policy_hash.clone().unwrap_or_default();
        let compliance_policy_schema_version =
            compliance_policy.schema_version.clone().unwrap_or_default();
        let compliance_policy_signature = compliance_policy
            .policy_signature
            .clone()
            .unwrap_or_default();
        let compliance_grace_state = HashMap::new();
        let ebpf_engine = init_ebpf_engine();
        let mut enrichment_cache = build_enrichment_cache(low_memory_host);

        let file_event_coalesce_window_ms = std::env::var("EGUARD_FILE_EVENT_COALESCE_WINDOW_MS")
            .ok()
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .unwrap_or(1_200);
        let event_txn_coalesce_window_ms = std::env::var("EGUARD_EVENT_TXN_COALESCE_WINDOW_MS")
            .ok()
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let mut file_event_coalesce_key_limit =
            std::env::var("EGUARD_FILE_EVENT_COALESCE_KEY_LIMIT")
                .ok()
                .and_then(|raw| raw.trim().parse::<usize>().ok())
                .unwrap_or(16_384)
                .max(512);
        let mut event_txn_coalesce_key_limit = std::env::var("EGUARD_EVENT_TXN_COALESCE_KEY_LIMIT")
            .ok()
            .and_then(|raw| raw.trim().parse::<usize>().ok())
            .unwrap_or(16_384)
            .max(512);
        let mut strict_budget_pending_threshold =
            std::env::var("EGUARD_STRICT_BUDGET_PENDING_THRESHOLD")
                .ok()
                .and_then(|raw| raw.trim().parse::<usize>().ok())
                .unwrap_or(512)
                .max(64);
        let mut strict_budget_raw_backlog_threshold =
            std::env::var("EGUARD_STRICT_BUDGET_RAW_BACKLOG_THRESHOLD")
                .ok()
                .and_then(|raw| raw.trim().parse::<usize>().ok())
                .unwrap_or(128)
                .max(32);
        let mut raw_event_backlog_cap = std::env::var("EGUARD_RAW_EVENT_BACKLOG_CAP")
            .ok()
            .and_then(|raw| raw.trim().parse::<usize>().ok())
            .unwrap_or(4_096)
            .max(256);
        let mut raw_event_ingest_cap = std::env::var("EGUARD_RAW_EVENT_INGEST_CAP")
            .ok()
            .and_then(|raw| raw.trim().parse::<usize>().ok())
            .unwrap_or(1_024)
            .clamp(128, raw_event_backlog_cap);
        apply_low_memory_runtime_budget(
            low_memory_host,
            &mut file_event_coalesce_key_limit,
            &mut event_txn_coalesce_key_limit,
            &mut strict_budget_pending_threshold,
            &mut strict_budget_raw_backlog_threshold,
            &mut raw_event_backlog_cap,
            &mut raw_event_ingest_cap,
        );
        let response_action_dedupe_window_secs =
            std::env::var("EGUARD_RESPONSE_ACTION_DEDUPE_WINDOW_SECS")
                .ok()
                .and_then(|raw| raw.trim().parse::<i64>().ok())
                .unwrap_or(30)
                .max(0);
        let response_action_dedupe_key_limit =
            std::env::var("EGUARD_RESPONSE_ACTION_DEDUPE_KEY_LIMIT")
                .ok()
                .and_then(|raw| raw.trim().parse::<usize>().ok())
                .unwrap_or(32_768)
                .max(1_024);
        let expensive_check_excluded_paths = parse_csv_env("EGUARD_EXPENSIVE_CHECK_EXCLUDED_PATHS");
        let expensive_check_excluded_processes =
            parse_csv_env("EGUARD_EXPENSIVE_CHECK_EXCLUDED_PROCESSES");
        let hash_finalize_delay_ms = std::env::var("EGUARD_FILE_HASH_FINALIZE_DELAY_MS")
            .ok()
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .unwrap_or(1_200);
        if low_memory_host {
            info!(
                mem_total_bytes = host_mem_total_bytes.unwrap_or_default(),
                detection_shards,
                raw_event_backlog_cap,
                raw_event_ingest_cap,
                strict_budget_pending_threshold,
                strict_budget_raw_backlog_threshold,
                file_event_coalesce_key_limit,
                event_txn_coalesce_key_limit,
                "applying low-memory runtime budget profile"
            );
        }
        enrichment_cache.set_hash_finalize_delay_ms(hash_finalize_delay_ms);
        enrichment_cache.set_expensive_check_exclusions(
            expensive_check_excluded_paths.clone(),
            expensive_check_excluded_processes.clone(),
        );

        let buffer = if config.offline_buffer_backend.eq_ignore_ascii_case("memory") {
            EventBuffer::memory(config.offline_buffer_cap_bytes)
        } else {
            match EventBuffer::sqlite(&config.offline_buffer_path, config.offline_buffer_cap_bytes)
            {
                Ok(buf) => buf,
                Err(err) => {
                    warn!(
                        error = %err,
                        backend = %config.offline_buffer_backend,
                        path = %config.offline_buffer_path,
                        "failed to initialize sqlite buffer, falling back to memory"
                    );
                    EventBuffer::memory(config.offline_buffer_cap_bytes)
                }
            }
        };

        let mut client = GrpcClient::with_mode(
            config.server_addr.clone(),
            TransportMode::parse(&config.transport_mode),
        );
        let ztna_client = if config.ztna_enabled {
            match TunnelClient::new(TunnelClientConfig {
                base_url: config.ztna_controller_base_url.clone(),
                request_timeout_secs: 10,
            }) {
                Ok(client) => Some(client),
                Err(err) => {
                    warn!(error = %err, "failed to initialize ztna tunnel client; disabling ztna runtime bootstrap");
                    None
                }
            }
        } else {
            None
        };
        let dlp_integrity_paths = [
            config.dlp_rules_path.clone(),
            config.dlp_fingerprint_pack_path.clone(),
            config.dlp_fingerprint_key_path.clone(),
        ];
        // dlp-state.json is a writable observation artifact, not a protected
        // runtime config. It changes after every detection by design.
        let self_protect_engine = SelfProtectEngine::from_env_with_paths(dlp_integrity_paths, []);
        if let (Some(cert), Some(key), Some(ca)) = (
            config.tls_cert_path.clone(),
            config.tls_key_path.clone(),
            config.tls_ca_path.clone(),
        ) {
            if let Err(err) = client.configure_tls(TlsConfig {
                cert_path: cert,
                key_path: key,
                ca_path: ca,
                pinned_ca_sha256: config.tls_pinned_ca_sha256.clone(),
                ca_pin_path: config.tls_ca_pin_path.clone(),
            }) {
                warn!(error = %err, "failed to configure TLS; continuing without TLS");
            }
        }

        if cfg!(debug_assertions)
            && std::env::var("EGUARD_ENABLE_BOOTSTRAP_TEST_COMMAND")
                .ok()
                .as_deref()
                == Some("1")
        {
            client.enqueue_mock_command(CommandEnvelope {
                command_id: "bootstrap-isolate-check".to_string(),
                command_type: "scan".to_string(),
                payload_json: "{\"scope\":\"quick\"}".to_string(),
            });
        }

        #[cfg(target_os = "linux")]
        {
            let mut hardening_config = LinuxHardeningConfig {
                drop_capability_bounding_set: config.self_protection_prevent_uninstall,
                ..LinuxHardeningConfig::default()
            };
            if config.detection_memory_scan_enabled
                && !hardening_config
                    .retained_capability_names
                    .iter()
                    .any(|cap| cap == "CAP_SYS_PTRACE")
            {
                hardening_config
                    .retained_capability_names
                    .push("CAP_SYS_PTRACE".to_string());
            }
            let hardening_report = apply_linux_hardening(&hardening_config);
            if hardening_report.has_failures() {
                warn!(
                    failed_steps = ?hardening_report.failed_step_names(),
                    dropped_capabilities = hardening_report.dropped_capability_count,
                    "linux hardening applied with failures"
                );
            } else {
                info!(
                    dropped_capabilities = hardening_report.dropped_capability_count,
                    "linux hardening applied"
                );
            }
        }

        #[cfg(target_os = "macos")]
        {
            use self_protect::{apply_macos_hardening, MacosHardeningConfig};
            let mac_config = MacosHardeningConfig {
                deny_attach: true,
                verify_code_signature: false, // requires signing identity
                set_dumpable_zero: true,
            };
            let report = apply_macos_hardening(&mac_config);
            if report.has_failures() {
                warn!(
                    failed_steps = ?report.failed_step_names(),
                    "macOS hardening applied with failures"
                );
            } else {
                info!("macOS hardening applied");
            }
        }

        let initial_mode = derive_runtime_mode(&config.mode, baseline_store.status);

        let mut playbook_engine = PlaybookEngine::new();
        playbook_engine.load_default_playbooks();

        let dlp_scanner = load_dlp_scanner(&config);
        let dlp_fingerprint = load_dlp_fingerprint_policy(&config);
        let breaker_max_blast_units = std::env::var("EGUARD_BREAKER_MAX_BLAST_UNITS")
            .ok()
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .unwrap_or(BREAKER_MAX_BLAST_UNITS)
            .min(BREAKER_MAX_BLAST_UNITS);
        let mut runtime = Self {
            limiter: KillRateLimiter::new(config.response.max_kills_per_minute),
            quarantine_limiter: KillRateLimiter::new(config.response.max_quarantines_per_minute),
            breaker: CircuitBreaker::load(breaker_max_blast_units),
            protected: {
                #[cfg(target_os = "linux")]
                {
                    ProtectedList::default_linux()
                }
                #[cfg(target_os = "macos")]
                {
                    ProtectedList::default_macos()
                }
                #[cfg(target_os = "windows")]
                {
                    ProtectedList::default_windows()
                }
            },
            compliance_policy,
            compliance_policy_id,
            compliance_policy_version,
            compliance_policy_hash,
            compliance_policy_schema_version,
            compliance_policy_signature,
            compliance_grace_state,
            baseline_store,
            ebpf_engine,
            enrichment_cache,
            buffer,
            detection_state,
            client,
            self_protect_engine,
            enrolled: config.enrollment_token.is_none() && config.bootstrap_config_path.is_none(),
            last_enrollment_attempt_unix: None,
            enrollment_backoff_secs: 5,
            config,
            tick_count: 0,
            runtime_mode: initial_mode,
            last_ebpf_stats: EbpfStats::default(),
            recent_ebpf_drops: 0,
            raw_event_backlog: VecDeque::new(),
            raw_event_backlog_cap,
            raw_event_ingest_cap,
            recent_file_event_keys: HashMap::new(),
            file_event_coalesce_window_ns: file_event_coalesce_window_ms.saturating_mul(1_000_000),
            event_txn_coalesce_window_ns: event_txn_coalesce_window_ms.saturating_mul(1_000_000),
            recent_event_txn_keys: HashMap::new(),
            suppressed_internal_process_pids: HashMap::new(),
            file_event_coalesce_key_limit,
            event_txn_coalesce_key_limit,
            strict_budget_mode: false,
            memory_pressure_mode: false,
            strict_budget_pending_threshold,
            strict_budget_raw_backlog_threshold,
            expensive_check_excluded_paths,
            expensive_check_excluded_processes,
            consecutive_send_failures: 0,
            last_self_protect_check_unix: None,
            last_config_permission_check_unix: None,
            last_heartbeat_attempt_unix: None,
            last_compliance_attempt_unix: None,
            last_compliance_checked_unix: None,
            last_compliance_result: None,
            last_compliance_remediations: HashMap::new(),
            compliance_alert_state: HashMap::new(),
            last_policy_fetch_unix: None,
            last_inventory_attempt_unix: None,
            last_command_fetch_attempt_unix: None,
            last_threat_intel_refresh_unix: None,
            last_baseline_save_unix: None,
            last_baseline_upload_unix: None,
            last_fleet_baseline_fetch_unix: None,
            baseline_upload_enabled,
            fim_policy: FimPolicyConfig::default(),
            usb_policy: UsbPolicyConfig::default(),
            deception_policy: DeceptionPolicyConfig::default(),
            hunting_policy: HuntingPolicyConfig::default(),
            zero_trust_policy: ZeroTrustPolicyConfig::default(),
            dlp_scanner,
            dlp_fingerprint_policy: dlp_fingerprint.as_ref().map(|(policy, _)| policy.clone()),
            dlp_fingerprint_key: dlp_fingerprint.map(|(_, key)| key),
            dlp_policy_engine: None,
            last_dlp_detection: None,
            fleet_seed_enabled,
            baseline_upload_canary_percent,
            fleet_seed_canary_percent,
            last_recovery_probe_unix: None,
            last_memory_scan_unix: None,
            last_kernel_integrity_scan_unix: None,
            tamper_forced_degraded: false,
            last_logged_posture: None,
            latest_threat_version: None,
            threat_intel_version_floor: None,
            latest_threat_published_at_unix: None,
            latest_custom_rule_hash: None,
            last_reload_report: None,
            metrics: RuntimeMetrics::default(),
            host_control: HostControlState::default(),
            auto_isolation_state: AutoIsolationState::default(),
            ioc_signal_buffer: Vec::new(),
            last_ioc_signal_upload_unix: None,
            last_campaign_fetch_unix: None,
            last_storage_hygiene_unix: None,
            last_isolation_failsafe_check_unix: None,
            active_campaign_iocs: std::collections::HashSet::new(),
            playbook_engine,
            dirty_baseline_keys,
            pending_control_plane_tasks: VecDeque::new(),
            pending_control_plane_sends: VecDeque::new(),
            completed_command_ids: VecDeque::new(),
            pending_commands: VecDeque::new(),
            pending_response_actions: VecDeque::new(),
            response_action_dedupe_window_secs,
            response_action_dedupe_key_limit,
            recent_response_action_keys: HashMap::new(),
            pending_response_reports: VecDeque::new(),
            control_plane_send_tasks: JoinSet::new(),
            response_report_tasks: JoinSet::new(),
            deferred_bundle_bootstrap_pending: false,
            background_reload_rx: None,
            ztna_sessions: super::ztna_tunnel::new_ztna_session_table(),
            ztna_client,
            ztna_last_outcome: None,
            tray_bookmark_refresh_pending: false,
            ztna_controller_reconcile_at: None,
        };

        if let Err(err) = runtime.ensure_ztna_wireguard_identity() {
            warn!(error = %err, "failed to resolve ztna wireguard identity");
        }
        runtime.seed_configured_ztna_app();
        runtime.bootstrap_threat_intel_replay_floor();

        // On macOS, defer the heavy bundle loading until after the first
        // heartbeat.  The bundle extraction + Sigma/YARA compilation blocks
        // the tokio worker thread for minutes, which starves heartbeat and
        // telemetry tasks.  Server-side IOC rules provide immediate coverage
        // while agent-side rules load incrementally.
        #[cfg(not(target_os = "macos"))]
        runtime.bootstrap_last_known_good_bundle();

        #[cfg(target_os = "macos")]
        {
            runtime.deferred_bundle_bootstrap_pending = true;
            info!("macOS: deferring bundle bootstrap until after first heartbeat");
        }

        runtime.run_storage_hygiene();

        // Recover from stale isolation on startup
        if let Some(state) = super::command_pipeline::isolation_state::read_isolation_state() {
            let now_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            if super::command_pipeline::isolation_state::is_failsafe_expired(&state, now_unix) {
                warn!(
                    elapsed_secs = now_unix - state.isolated_at_unix,
                    timeout_secs = state.failsafe_timeout_secs,
                    "recovering from stale isolation after agent restart"
                );
                super::command_pipeline::isolation_state::force_remove_isolation();
                super::command_pipeline::isolation_state::clear_isolation_state();
            } else {
                info!(
                    remaining_secs =
                        state.failsafe_timeout_secs - (now_unix - state.isolated_at_unix),
                    "agent restarted while isolated; failsafe active"
                );
                runtime.host_control.isolated = true;
            }
        }

        Ok(runtime)
    }

    pub async fn shutdown(&mut self) {
        self.stop_all_ztna_sessions("agent shutdown", false).await;
        if let Err(err) = self.queue_all_pam_launch_cleanup() {
            warn!(error = %err, "failed to queue pam cleanup during agent shutdown");
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn observability_snapshot(&self) -> RuntimeObservabilitySnapshot {
        RuntimeObservabilitySnapshot {
            tick_count: self.tick_count,
            runtime_mode: runtime_mode_label(&self.runtime_mode).to_string(),
            pending_event_count: self.buffer.pending_count(),
            pending_event_bytes: self.buffer.pending_bytes(),
            consecutive_send_failures: self.consecutive_send_failures,
            recent_ebpf_drops: self.recent_ebpf_drops,
            strict_budget_mode: self.strict_budget_mode,
            raw_event_backlog_depth: self.raw_event_backlog.len(),
            raw_event_backlog_cap: self.raw_event_backlog_cap,
            event_txn_coalesce_key_count: self.recent_event_txn_keys.len(),
            response_action_dedupe_key_count: self.recent_response_action_keys.len(),
            ebpf_failed_probe_count: self.last_ebpf_stats.failed_probes.len(),
            ebpf_attach_degraded: !self.last_ebpf_stats.failed_probes.is_empty(),
            ebpf_btf_available: self.last_ebpf_stats.btf_available,
            ebpf_lsm_available: self.last_ebpf_stats.lsm_available,
            ebpf_kernel_version: self.last_ebpf_stats.kernel_version.clone(),
            degraded_due_to_send_failures: self.metrics.degraded_due_to_send_failures,
            degraded_due_to_self_protection: self.metrics.degraded_due_to_self_protection,
            last_degraded_cause: self
                .metrics
                .last_degraded_cause
                .map(|cause| cause.label().to_string()),
            last_tick_total_micros: self.metrics.last_tick_total_micros,
            max_tick_total_micros: self.metrics.max_tick_total_micros,
            last_evaluate_micros: self.metrics.last_evaluate_micros,
            last_connected_tick_micros: self.metrics.last_connected_tick_micros,
            last_degraded_tick_micros: self.metrics.last_degraded_tick_micros,
            last_send_event_batch_micros: self.metrics.last_send_event_batch_micros,
            last_heartbeat_micros: self.metrics.last_heartbeat_micros,
            last_compliance_micros: self.metrics.last_compliance_micros,
            last_inventory_micros: self.metrics.last_inventory_micros,
            last_threat_intel_refresh_micros: self.metrics.last_threat_intel_refresh_micros,
            last_control_plane_sync_micros: self.metrics.last_control_plane_sync_micros,
            pending_control_plane_task_count: self.pending_control_plane_tasks.len(),
            pending_control_plane_send_count: self.pending_control_plane_sends.len(),
            last_control_plane_execute_count: self.metrics.last_control_plane_execute_count,
            last_control_plane_queue_depth: self.metrics.last_control_plane_queue_depth,
            max_control_plane_queue_depth: self.metrics.max_control_plane_queue_depth,
            last_control_plane_oldest_age_secs: self.metrics.last_control_plane_oldest_age_secs,
            max_control_plane_oldest_age_secs: self.metrics.max_control_plane_oldest_age_secs,
            last_command_sync_micros: self.metrics.last_command_sync_micros,
            pending_command_count: self.pending_commands.len(),
            last_command_fetch_count: self.metrics.last_command_fetch_count,
            last_command_execute_count: self.metrics.last_command_execute_count,
            last_command_backlog_depth: self.metrics.last_command_backlog_depth,
            max_command_backlog_depth: self.metrics.max_command_backlog_depth,
            last_command_backlog_oldest_age_secs: self.metrics.last_command_backlog_oldest_age_secs,
            max_command_backlog_oldest_age_secs: self.metrics.max_command_backlog_oldest_age_secs,
            pending_response_count: self.pending_response_actions.len(),
            pending_response_report_count: self.pending_response_reports.len(),
            last_response_execute_count: self.metrics.last_response_execute_count,
            last_response_queue_depth: self.metrics.last_response_queue_depth,
            max_response_queue_depth: self.metrics.max_response_queue_depth,
            last_response_oldest_age_secs: self.metrics.last_response_oldest_age_secs,
            max_response_oldest_age_secs: self.metrics.max_response_oldest_age_secs,
            baseline_rows_uploaded_total: self.metrics.baseline_rows_uploaded_total,
            baseline_seed_rows_applied_total: self.metrics.baseline_seed_rows_applied_total,
            baseline_upload_payload_reject_total: self.metrics.baseline_upload_payload_reject_total,
            baseline_stale_transition_total: self.metrics.baseline_stale_transition_total,
            telemetry_coalesced_events_total: self.metrics.telemetry_coalesced_events_total,
            telemetry_raw_backlog_dropped_total: self.metrics.telemetry_raw_backlog_dropped_total,
            telemetry_event_txn_total: self.metrics.telemetry_event_txn_total,
            telemetry_event_txn_coalesced_total: self.metrics.telemetry_event_txn_coalesced_total,
            response_action_deduped_total: self.metrics.response_action_deduped_total,
            strict_budget_mode_transition_total: self.metrics.strict_budget_mode_transition_total,
            control_plane_task_replaced_total: self.metrics.control_plane_task_replaced_total,
            control_plane_send_replaced_total: self.metrics.control_plane_send_replaced_total,
            control_plane_task_dropped_total: self.metrics.control_plane_task_dropped_total,
            control_plane_send_dropped_total: self.metrics.control_plane_send_dropped_total,
            response_report_dropped_total: self.metrics.response_report_dropped_total,
        }
    }

    pub(super) fn transition_to_degraded(&mut self, cause: DegradedCause) {
        let was_degraded = matches!(self.runtime_mode, AgentMode::Degraded);
        self.runtime_mode = AgentMode::Degraded;
        self.metrics.last_degraded_cause = Some(cause);
        if was_degraded {
            return;
        }

        match cause {
            DegradedCause::SendFailures => {
                self.metrics.degraded_due_to_send_failures =
                    self.metrics.degraded_due_to_send_failures.saturating_add(1);
            }
            DegradedCause::SelfProtection => {
                self.metrics.degraded_due_to_self_protection = self
                    .metrics
                    .degraded_due_to_self_protection
                    .saturating_add(1);
            }
        }
    }

    pub(super) fn reset_tick_stage_metrics(&mut self) {
        self.metrics.last_connected_tick_micros = 0;
        self.metrics.last_degraded_tick_micros = 0;
        self.metrics.last_send_event_batch_micros = 0;
        self.metrics.last_heartbeat_micros = 0;
        self.metrics.last_compliance_micros = 0;
        self.metrics.last_inventory_micros = 0;
        self.metrics.last_threat_intel_refresh_micros = 0;
        self.metrics.last_control_plane_sync_micros = 0;
        self.metrics.last_control_plane_execute_count = 0;
        self.metrics.last_control_plane_queue_depth = self.pending_control_plane_tasks.len();
        self.metrics.last_control_plane_oldest_age_secs = 0;
        self.metrics.max_control_plane_queue_depth = self
            .metrics
            .max_control_plane_queue_depth
            .max(self.pending_control_plane_tasks.len());
        self.metrics.last_command_sync_micros = 0;
        self.metrics.last_command_fetch_count = 0;
        self.metrics.last_command_execute_count = 0;
        self.metrics.last_command_backlog_depth = self.pending_commands.len();
        self.metrics.last_command_backlog_oldest_age_secs = 0;
        self.metrics.max_command_backlog_depth = self
            .metrics
            .max_command_backlog_depth
            .max(self.pending_commands.len());
        self.metrics.last_response_execute_count = 0;
        self.metrics.last_response_queue_depth = self.pending_response_actions.len();
        self.metrics.last_response_oldest_age_secs = 0;
        self.metrics.max_response_queue_depth = self
            .metrics
            .max_response_queue_depth
            .max(self.pending_response_actions.len());
    }

    /// Run the deferred bundle bootstrap if pending.  Called from tick()
    /// after the heartbeat loop has had time to establish connectivity.
    pub(super) fn run_deferred_bundle_bootstrap(&mut self) {
        if !self.deferred_bundle_bootstrap_pending {
            return;
        }
        self.deferred_bundle_bootstrap_pending = false;
        info!("running deferred bundle bootstrap now");
        self.bootstrap_last_known_good_bundle();
    }

    pub(super) fn heartbeat_config_version(&self) -> String {
        if let Some(version) = &self.latest_threat_version {
            return version.clone();
        }
        self.detection_state
            .version()
            .ok()
            .flatten()
            .unwrap_or_default()
    }
}

fn parse_runtime_flag(name: &str, default_value: bool) -> bool {
    std::env::var(name)
        .ok()
        .map(|raw| {
            let raw = raw.trim();
            raw.eq_ignore_ascii_case("1")
                || raw.eq_ignore_ascii_case("true")
                || raw.eq_ignore_ascii_case("yes")
                || raw.eq_ignore_ascii_case("on")
        })
        .unwrap_or(default_value)
}

fn parse_percentage_env(name: &str, default_value: u8) -> u8 {
    std::env::var(name)
        .ok()
        .and_then(|raw| raw.trim().parse::<u16>().ok())
        .map(|value| value.min(100) as u8)
        .unwrap_or(default_value.min(100))
}

fn parse_csv_env(name: &str) -> Vec<String> {
    std::env::var(name)
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
}

const LOW_MEMORY_ENRICHMENT_PROCESS_CACHE_ENTRIES: usize = 256;
const LOW_MEMORY_ENRICHMENT_FILE_HASH_ENTRIES: usize = 2_048;
const LOW_MEMORY_FILE_EVENT_COALESCE_KEY_LIMIT: usize = 4_096;
const LOW_MEMORY_EVENT_TXN_COALESCE_KEY_LIMIT: usize = 4_096;
const LOW_MEMORY_STRICT_BUDGET_PENDING_THRESHOLD: usize = 256;
const LOW_MEMORY_STRICT_BUDGET_RAW_BACKLOG_THRESHOLD: usize = 64;
const LOW_MEMORY_RAW_EVENT_BACKLOG_CAP: usize = 1_024;
const LOW_MEMORY_RAW_EVENT_INGEST_CAP: usize = 256;

fn enrichment_cache_limits(low_memory_host: bool) -> (usize, usize) {
    if low_memory_host {
        (
            LOW_MEMORY_ENRICHMENT_PROCESS_CACHE_ENTRIES,
            LOW_MEMORY_ENRICHMENT_FILE_HASH_ENTRIES,
        )
    } else {
        (500, 10_000)
    }
}

fn build_enrichment_cache(low_memory_host: bool) -> EnrichmentCache {
    let (process_entries, file_hash_entries) = enrichment_cache_limits(low_memory_host);
    EnrichmentCache::new(process_entries, file_hash_entries)
}

fn apply_low_memory_runtime_budget(
    low_memory_host: bool,
    file_event_coalesce_key_limit: &mut usize,
    event_txn_coalesce_key_limit: &mut usize,
    strict_budget_pending_threshold: &mut usize,
    strict_budget_raw_backlog_threshold: &mut usize,
    raw_event_backlog_cap: &mut usize,
    raw_event_ingest_cap: &mut usize,
) {
    if !low_memory_host {
        *raw_event_ingest_cap = (*raw_event_ingest_cap).clamp(128, *raw_event_backlog_cap);
        return;
    }

    *file_event_coalesce_key_limit = (*file_event_coalesce_key_limit)
        .min(LOW_MEMORY_FILE_EVENT_COALESCE_KEY_LIMIT)
        .max(512);
    *event_txn_coalesce_key_limit = (*event_txn_coalesce_key_limit)
        .min(LOW_MEMORY_EVENT_TXN_COALESCE_KEY_LIMIT)
        .max(512);
    *strict_budget_pending_threshold = (*strict_budget_pending_threshold)
        .min(LOW_MEMORY_STRICT_BUDGET_PENDING_THRESHOLD)
        .max(64);
    *strict_budget_raw_backlog_threshold = (*strict_budget_raw_backlog_threshold)
        .min(LOW_MEMORY_STRICT_BUDGET_RAW_BACKLOG_THRESHOLD)
        .max(32);
    *raw_event_backlog_cap = (*raw_event_backlog_cap)
        .min(LOW_MEMORY_RAW_EVENT_BACKLOG_CAP)
        .max(256);
    *raw_event_ingest_cap = (*raw_event_ingest_cap)
        .min(LOW_MEMORY_RAW_EVENT_INGEST_CAP)
        .clamp(128, *raw_event_backlog_cap);
}

#[cfg(test)]
mod runtime_budget_tests {
    use super::{
        apply_low_memory_runtime_budget, enrichment_cache_limits,
        LOW_MEMORY_ENRICHMENT_FILE_HASH_ENTRIES, LOW_MEMORY_ENRICHMENT_PROCESS_CACHE_ENTRIES,
    };

    #[test]
    fn low_memory_budget_clamps_runtime_caps() {
        let mut file_keys = 16_384usize;
        let mut txn_keys = 16_384usize;
        let mut pending_threshold = 512usize;
        let mut raw_threshold = 128usize;
        let mut backlog_cap = 4_096usize;
        let mut ingest_cap = 1_024usize;

        apply_low_memory_runtime_budget(
            true,
            &mut file_keys,
            &mut txn_keys,
            &mut pending_threshold,
            &mut raw_threshold,
            &mut backlog_cap,
            &mut ingest_cap,
        );

        assert_eq!(file_keys, 4_096);
        assert_eq!(txn_keys, 4_096);
        assert_eq!(pending_threshold, 256);
        assert_eq!(raw_threshold, 64);
        assert_eq!(backlog_cap, 1_024);
        assert_eq!(ingest_cap, 256);
    }

    #[test]
    fn low_memory_budget_preserves_existing_stricter_caps() {
        let mut file_keys = 1_024usize;
        let mut txn_keys = 2_048usize;
        let mut pending_threshold = 128usize;
        let mut raw_threshold = 48usize;
        let mut backlog_cap = 512usize;
        let mut ingest_cap = 192usize;

        apply_low_memory_runtime_budget(
            true,
            &mut file_keys,
            &mut txn_keys,
            &mut pending_threshold,
            &mut raw_threshold,
            &mut backlog_cap,
            &mut ingest_cap,
        );

        assert_eq!(file_keys, 1_024);
        assert_eq!(txn_keys, 2_048);
        assert_eq!(pending_threshold, 128);
        assert_eq!(raw_threshold, 48);
        assert_eq!(backlog_cap, 512);
        assert_eq!(ingest_cap, 192);
    }

    #[test]
    fn low_memory_hosts_use_smaller_enrichment_caches() {
        let small = enrichment_cache_limits(true);
        let full = enrichment_cache_limits(false);
        assert_eq!(small.0, LOW_MEMORY_ENRICHMENT_PROCESS_CACHE_ENTRIES);
        assert_eq!(small.1, LOW_MEMORY_ENRICHMENT_FILE_HASH_ENTRIES);
        assert!(full.0 > small.0);
        assert!(full.1 > small.1);
    }

    #[test]
    fn dlp_loader_accepts_valid_pack_and_rejects_invalid_or_disabled_config() {
        let dir = std::env::temp_dir().join(format!(
            "eguard-dlp-loader-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create tempdir");
        let path = dir.join("dlp.json");
        std::fs::write(
            &path,
            r#"{"schema_version":"1","pack_id":"indonesia","version":"1.0.0","rules":[{"id":"id.nik","name":"NIK","pattern":"\\b\\d{16}\\b","validator":"context_only","context":["nik"],"severity":"high","default_action":"alert","regulations":["UU PDP"],"redaction":"mask_middle","max_matches":1}]}"#,
        )
        .expect("write valid pack");

        let mut valid = crate::config::AgentConfig::default();
        valid.dlp_enabled = true;
        valid.dlp_rules_path = path.to_string_lossy().into_owned();
        assert!(super::load_dlp_scanner(&valid).is_some());

        let mut invalid = valid.clone();
        invalid.dlp_rules_path = dir.join("invalid.json").to_string_lossy().into_owned();
        std::fs::write(&invalid.dlp_rules_path, "not-json").expect("write invalid pack");
        assert!(super::load_dlp_scanner(&invalid).is_none());

        invalid.dlp_enabled = false;
        assert!(super::load_dlp_scanner(&invalid).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dlp_manifest_hash_rejects_tampered_artifact() {
        let dir = std::env::temp_dir().join(format!(
            "eguard-dlp-manifest-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("rules")).expect("create tempdir");
        let path = dir.join("rules/indonesia.json");
        let key_path = dir.join("fingerprint.key");
        std::fs::write(&path, b"synthetic dlp pack").expect("write pack");
        std::fs::write(&key_path, b"synthetic fingerprint key").expect("write key");
        let hash = super::sha256_file_hex(&path).expect("hash pack");
        let key_hash = super::sha256_file_hex(&key_path).expect("hash key");
        std::fs::write(
            dir.join("manifest.json"),
            format!(
                r#"{{"bundle_type":"eguard-dlp-rules","signed":false,"files":{{"rules/indonesia.json":"sha256:{hash}","fingerprint.key":"sha256:{key_hash}"}}}}"#
            ),
        )
        .expect("write manifest");

        assert!(super::verify_dlp_artifact(&path).is_ok());
        assert!(super::verify_dlp_artifact(&key_path).is_ok());
        std::fs::write(&path, b"tampered dlp pack").expect("tamper pack");
        assert!(super::verify_dlp_artifact(&path)
            .expect_err("tampered pack must fail")
            .contains("sha256 mismatch"));
        std::fs::write(&key_path, b"tampered fingerprint key").expect("tamper key");
        assert!(super::verify_dlp_artifact(&key_path)
            .expect_err("tampered key must fail")
            .contains("sha256 mismatch"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
