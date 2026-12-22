use std::time::Duration;

use anyhow::{Context, Result};
use tokio_stream::iter;
use tonic::transport::Channel;
use tracing::warn;

use crate::pb;
use crate::types::{
    ArtifactUploadEnvelope, ArtifactUploadResult, BookmarkCredential, CertificatePolicyEnvelope,
    CommandEnvelope, ComplianceEnvelope, EnrollmentEnvelope, EnrollmentResultEnvelope,
    EventEnvelope, FleetBaselineEnvelope, HeartbeatRuntimeEnvelope, InventoryEnvelope,
    PolicyEnvelope, ResponseEnvelope, ServerState, ThreatIntelVersionEnvelope,
    ZtnaBookmarkEnvelope, ZtnaBookmarkListEnvelope,
};

use super::{
    from_pb_agent_command, from_pb_server_command, map_response_action, map_response_confidence,
    normalize_response_action_label, now_unix, to_pb_telemetry_event, Client,
    MAX_GRPC_RECV_MSG_SIZE_BYTES,
};

impl Client {
    pub(super) async fn send_events_grpc(&self, batch: &[EventEnvelope]) -> Result<()> {
        self.with_retry("send_events_grpc_stream", || async {
            let mut client = self.telemetry_client().await?;
            let events: Vec<pb::TelemetryEvent> = batch.iter().map(to_pb_telemetry_event).collect();
            let telemetry_batch = pb::TelemetryBatch {
                agent_id: batch
                    .first()
                    .map(|e| e.agent_id.clone())
                    .unwrap_or_default(),
                events,
                compressed: false,
                events_compressed: Vec::new(),
            };
            let stream = iter([telemetry_batch]);
            client
                .stream_events(tonic::Request::new(stream))
                .await
                .context("stream_events RPC failed")?;
            Ok(())
        })
        .await
    }

    pub(super) async fn enroll_grpc(
        &self,
        enrollment: &EnrollmentEnvelope,
    ) -> Result<Option<EnrollmentResultEnvelope>> {
        self.with_retry("enroll_grpc", || async {
            if enrollment.enrollment_token.is_some() {
                warn!("sending enrollment token via EnrollRequest");
            }

            let mut client = self.agent_control_client().await?;
            let response = client
                .enroll(pb::EnrollRequest {
                    enrollment_token: enrollment.enrollment_token.clone().unwrap_or_default(),
                    hostname: enrollment.hostname.clone(),
                    mac_address: enrollment.mac.clone(),
                    os_type: {
                        #[cfg(target_os = "linux")]
                        {
                            "linux"
                        }
                        #[cfg(target_os = "macos")]
                        {
                            "macos"
                        }
                        #[cfg(target_os = "windows")]
                        {
                            "windows"
                        }
                    }
                    .to_string(),
                    os_version: String::new(),
                    kernel_version: String::new(),
                    agent_version: self.agent_version.clone(),
                    machine_id: String::new(),
                    // Placeholder PKCS#10 marker keeps enrollment compatible with servers that
                    // reject empty CSR while still allowing static fallback issuance.
                    csr: b"pkcs10-csr-placeholder".to_vec(),
                    capabilities: Some(pb::AgentCapabilities {
                        ebpf_supported: cfg!(target_os = "linux"),
                        lsm_supported: cfg!(target_os = "linux"),
                        yara_supported: true,
                        ebpf_programs: Vec::new(),
                        dlp_capabilities: Vec::new(),
                    }),
                    tenant_id: enrollment.tenant_id.clone().unwrap_or_default(),
                    agent_id: enrollment.agent_id.clone(),
                    mac: enrollment.mac.clone(),
                })
                .await
                .context("enroll RPC failed")?
                .into_inner();
            Ok(Some(EnrollmentResultEnvelope {
                agent_id: response.agent_id,
                signed_certificate: response.signed_certificate,
                ca_certificate: response.ca_certificate,
                initial_policy: response.initial_policy,
                agent_api_token: response.agent_api_token,
            }))
        })
        .await
    }

    pub(super) async fn send_heartbeat_grpc(
        &self,
        agent_id: &str,
        compliance_status: &str,
        config_version: &str,
        baseline_status: &str,
        runtime: Option<&HeartbeatRuntimeEnvelope>,
    ) -> Result<Option<PolicyEnvelope>> {
        self.with_retry("heartbeat_grpc", || async {
            let mut client = self.agent_control_client().await?;
            let last_bookmark_version = self
                .grpc_last_ztna_bookmarks
                .lock()
                .ok()
                .and_then(|payload| payload.as_ref().map(|bookmarks| bookmarks.version.clone()))
                .unwrap_or_default();
            let response = client
                .heartbeat(pb::HeartbeatRequest {
                    agent_id: agent_id.to_string(),
                    timestamp: now_unix(),
                    agent_version: self.agent_version.clone(),
                    status: runtime.map(|runtime| pb::AgentStatus {
                        mode: match runtime.status.mode.trim().to_ascii_lowercase().as_str() {
                            "active" => pb::AgentMode::Active as i32,
                            "degraded" => pb::AgentMode::Degraded as i32,
                            _ => pb::AgentMode::Learning as i32,
                        },
                        autonomous_response_enabled: runtime.status.autonomous_response_enabled,
                        active_sigma_rules: runtime.status.active_sigma_rules,
                        active_yara_rules: runtime.status.active_yara_rules,
                        active_ioc_entries: runtime.status.active_ioc_entries,
                        last_detection: runtime.status.last_detection.clone(),
                        last_response_action: runtime.status.last_response_action.clone(),
                        dlp_status: Some(dlp_status_from_runtime(runtime)),
                    }),
                    resource_usage: runtime.map(|runtime| pb::ResourceUsage {
                        cpu_percent: runtime.resource_usage.cpu_percent,
                        memory_rss_bytes: runtime.resource_usage.memory_rss_bytes,
                        disk_usage_bytes: runtime.resource_usage.disk_usage_bytes,
                        events_per_second: runtime.resource_usage.events_per_second,
                    }),
                    baseline_report: Some(pb::BaselineReport {
                        status: match baseline_status {
                            "active" => pb::BaselineStatus::BaselineActive as i32,
                            "stale" => pb::BaselineStatus::BaselineStale as i32,
                            _ => pb::BaselineStatus::BaselineLearning as i32,
                        },
                        ..Default::default()
                    }),
                    config_version: config_version.to_string(),
                    buffered_events: runtime.map(|r| r.buffered_events).unwrap_or(0),
                    ztna_sessions: runtime
                        .map(|r| r.ztna_sessions.iter().map(ztna_session_to_pb).collect())
                        .unwrap_or_default(),
                    last_bookmark_version,
                    dlp_status: runtime.map(dlp_status_from_runtime),
                    compliance_status: compliance_status.to_string(),
                    sent_at_unix: now_unix(),
                })
                .await
                .context("heartbeat RPC failed")?
                .into_inner();

            if let Some(fleet_report) = response.fleet_baseline {
                let fleet_rows = fleet_baselines_from_report(&fleet_report);
                if !fleet_rows.is_empty() {
                    if let Ok(mut guard) = self.grpc_last_fleet_baselines.lock() {
                        *guard = fleet_rows;
                    }
                }
            }
            if let Some(bookmarks) = response.ztna_bookmarks {
                if let Ok(mut guard) = self.grpc_last_ztna_bookmarks.lock() {
                    *guard = Some(bookmarks_from_pb(&bookmarks));
                }
            }
            Ok(response.policy_update.map(|update| PolicyEnvelope {
                config_version: update.config_version,
                policy_json: update.policy_json,
                ..PolicyEnvelope::default()
            }))
        })
        .await
    }

    pub(super) async fn send_compliance_grpc(&self, compliance: &ComplianceEnvelope) -> Result<()> {
        self.with_retry("compliance_grpc", || async {
            let mut client = self.compliance_client().await?;
            let checked_at = if compliance.checked_at_unix > 0 {
                compliance.checked_at_unix
            } else {
                now_unix()
            };
            let checks = compliance
                .checks
                .iter()
                .map(|check| pb::ComplianceCheckResult {
                    check_type: check.check_type.clone(),
                    status: map_check_status(&check.status) as i32,
                    actual_value: check.actual_value.clone(),
                    expected_value: check.expected_value.clone(),
                    detail: check.detail.clone(),
                    auto_remediated: check.auto_remediated,
                    remediation_detail: check.remediation_detail.clone(),
                    check_id: check.check_id.clone(),
                    severity: check.severity.clone(),
                    evidence_json: check.evidence_json.clone(),
                    evidence_source: check.evidence_source.clone(),
                    collected_at_unix: check.collected_at_unix,
                    grace_expires_at_unix: check.grace_expires_at_unix,
                    remediation_action_id: check.remediation_action_id.clone(),
                })
                .collect::<Vec<_>>();
            let overall_status =
                map_overall_status(&compliance.overall_status, &compliance.status) as i32;
            client
                .report_compliance(pb::ComplianceReport {
                    agent_id: compliance.agent_id.clone(),
                    policy_id: compliance.policy_id.clone(),
                    policy_version: compliance.policy_version.clone(),
                    checked_at,
                    checks,
                    overall_status,
                    policy_hash: compliance.policy_hash.clone(),
                    schema_version: compliance.schema_version.clone(),
                    check_type: compliance.check_type.clone(),
                    status: compliance.status.clone(),
                    detail: compliance.detail.clone(),
                    expected_value: compliance.expected_value.clone(),
                    actual_value: compliance.actual_value.clone(),
                    checked_at_unix: checked_at,
                })
                .await
                .context("report_compliance RPC failed")?;
            Ok(())
        })
        .await
    }

    pub(super) async fn send_inventory_grpc(&self, inventory: &InventoryEnvelope) -> Result<()> {
        self.with_retry("inventory_grpc", || async {
            let mut client = self.telemetry_client().await?;
            client
                .report_inventory(pb::InventoryReport {
                    agent_id: inventory.agent_id.clone(),
                    os_type: inventory.os_type.clone(),
                    os_version: inventory.os_version.clone(),
                    kernel_version: inventory.kernel_version.clone(),
                    hostname: inventory.hostname.clone(),
                    device_model: inventory.device_model.clone(),
                    device_serial: inventory.device_serial.clone(),
                    user: inventory.user.clone(),
                    ownership: inventory.ownership.clone(),
                    disk_encrypted: inventory.disk_encrypted,
                    jailbreak_detected: inventory.jailbreak_detected,
                    root_detected: inventory.root_detected,
                    mac: inventory.mac.clone(),
                    ip_address: inventory.ip_address.clone(),
                    collected_at_unix: inventory.collected_at_unix,
                    attributes: inventory.attributes.clone(),
                })
                .await
                .context("report_inventory RPC failed")?;
            Ok(())
        })
        .await
    }

    pub(super) async fn send_response_grpc(&self, response: &ResponseEnvelope) -> Result<()> {
        self.with_retry("response_grpc", || async {
            let mut client = self.response_client().await?;
            let action_label = normalize_response_action_label(&response.action_type);
            let action = map_response_action(&action_label);
            let detail = match action_label.as_str() {
                "kill_process" | "kill_tree" => {
                    Some(pb::response_report::Detail::Kill(pb::KillReport {
                        target_pid: response.target_pid as i64,
                        target_exe: response.target_process.clone(),
                        killed_pids: response.killed_pids.iter().map(|pid| *pid as i64).collect(),
                    }))
                }
                "quarantine_file" | "restore_quarantine" => Some(
                    pb::response_report::Detail::Quarantine(pb::QuarantineReport {
                        original_path: response.file_path.clone().unwrap_or_default(),
                        quarantine_path: response.quarantine_path.clone().unwrap_or_default(),
                        sha256: response.sha256.clone().unwrap_or_default(),
                        file_size: response.file_size as i64,
                        detection_rule: response.rule_name.clone(),
                    }),
                ),
                _ => None,
            };

            client
                .report_response(pb::ResponseReport {
                    agent_id: response.agent_id.clone(),
                    alert_id: String::new(),
                    action: action as i32,
                    confidence: map_response_confidence(&response.confidence) as i32,
                    detection_layers: response.detection_layers.clone(),
                    detection_to_action_us: 0,
                    success: response.success,
                    error_message: response.error_message.clone(),
                    timestamp: now_unix(),
                    detail,
                    detail_text: response.error_message.clone(),
                    created_at_unix: now_unix(),
                    action_type_label: action_label,
                })
                .await
                .context("report_response RPC failed")?;
            Ok(())
        })
        .await
    }

    pub(super) async fn stream_command_channel_grpc(
        &self,
        agent_id: &str,
        completed_command_ids: &[String],
        limit: usize,
    ) -> Result<Vec<CommandEnvelope>> {
        self.with_retry("command_channel_grpc", || async {
            let mut client = self.command_client().await?;
            let response = client
                .command_channel(pb::CommandPollRequest {
                    agent_id: agent_id.to_string(),
                    completed_command_ids: completed_command_ids.to_vec(),
                })
                .await
                .context("command_channel RPC failed")?;

            let mut stream = response.into_inner();
            let mut out = Vec::with_capacity(limit);
            while out.len() < limit {
                match tokio::time::timeout(Duration::from_millis(350), stream.message()).await {
                    Ok(Ok(Some(command))) => out.push(from_pb_server_command(command)),
                    Ok(Ok(None)) => break,
                    Ok(Err(err)) => {
                        return Err(err).context("command_channel stream read failed");
                    }
                    Err(_) => break,
                }
            }

            Ok(out)
        })
        .await
    }

    pub(super) async fn poll_commands_grpc(
        &self,
        agent_id: &str,
        limit: usize,
    ) -> Result<Vec<CommandEnvelope>> {
        self.with_retry("fetch_commands_grpc", || async {
            let mut client = self.command_client().await?;
            let response = client
                .poll_commands(pb::PollCommandsRequest {
                    agent_id: agent_id.to_string(),
                    limit: limit as i32,
                })
                .await
                .context("poll_commands RPC failed")?
                .into_inner();

            Ok(response
                .commands
                .into_iter()
                .map(from_pb_agent_command)
                .collect::<Vec<_>>())
        })
        .await
    }

    pub(super) async fn ack_command_grpc(
        &self,
        agent_id: &str,
        command_id: &str,
        status: &str,
        result_json: Option<&str>,
    ) -> Result<()> {
        let result_json_owned = result_json.unwrap_or_default().to_string();
        self.with_retry("ack_command_grpc", || {
            let result_json_clone = result_json_owned.clone();
            async move {
                let mut client = self.command_client().await?;
                client
                    .ack_command(pb::AckCommandRequest {
                        command_id: command_id.to_string(),
                        status: status.to_string(),
                        agent_id: agent_id.to_string(),
                        result_json: result_json_clone,
                    })
                    .await
                    .context("ack_command RPC failed")?;
                Ok(())
            }
        })
        .await
    }

    pub(super) async fn fetch_latest_threat_intel_grpc(
        &self,
    ) -> Result<Option<ThreatIntelVersionEnvelope>> {
        self.with_retry("threat_intel_grpc", || async {
            let mut client = self.agent_control_client().await?;
            let res = client
                .get_latest_threat_intel(pb::ThreatIntelRequest {
                    agent_id: String::new(),
                })
                .await
                .context("get_latest_threat_intel RPC failed")?
                .into_inner();
            Ok(map_threat_intel_response(res))
        })
        .await
    }

    pub(super) async fn check_server_state_grpc(&self) -> Result<Option<ServerState>> {
        self.with_retry("check_state_grpc", || async {
            let mut client = self.agent_control_client().await?;
            let res = client
                .ping(pb::PingRequest {
                    agent_id: String::new(),
                })
                .await
                .context("ping RPC failed")?
                .into_inner();

            if res.status.is_empty() {
                Ok(None)
            } else {
                Ok(Some(ServerState {
                    persistence_enabled: false,
                }))
            }
        })
        .await
    }

    pub(super) async fn fetch_policy_grpc(&self, agent_id: &str) -> Result<Option<PolicyEnvelope>> {
        self.with_retry("fetch_policy_grpc", || async {
            let mut client = self.agent_service_client().await?;
            let response = client
                .get_policy(pb::PolicyRequest {
                    agent_id: agent_id.to_string(),
                })
                .await
                .context("get_policy RPC failed")?
                .into_inner();

            let cert_policy = response
                .certificate_policy
                .map(|policy| CertificatePolicyEnvelope {
                    pinned_ca_sha256: policy.pinned_ca_sha256,
                    rotate_before_expiry_days: policy.rotate_before_expiry_days,
                    seamless_rotation: policy.seamless_rotation,
                    require_client_cert_for_all_rpcs_except_enroll: policy
                        .require_client_cert_for_all_rpcs_except_enroll,
                    grpc_max_recv_msg_size_bytes: policy.grpc_max_recv_msg_size_bytes,
                    grpc_port: policy.grpc_port,
                });

            if response.policy_id.trim().is_empty()
                && response.config_version.trim().is_empty()
                && response.policy_json.trim().is_empty()
                && cert_policy.is_none()
            {
                Ok(None)
            } else {
                Ok(Some(PolicyEnvelope {
                    policy_id: response.policy_id,
                    config_version: response.config_version,
                    policy_json: response.policy_json,
                    certificate_policy: cert_policy,
                    policy_version: response.policy_version,
                    policy_hash: response.policy_hash,
                    policy_signature: response.policy_signature,
                    schema_version: response.schema_version,
                    issued_at_unix: response.issued_at_unix,
                }))
            }
        })
        .await
    }

    async fn telemetry_client(
        &self,
    ) -> Result<pb::telemetry_service_client::TelemetryServiceClient<Channel>> {
        let channel = self.connect_channel().await?;
        Ok(
            pb::telemetry_service_client::TelemetryServiceClient::new(channel)
                .max_decoding_message_size(MAX_GRPC_RECV_MSG_SIZE_BYTES),
        )
    }

    async fn command_client(
        &self,
    ) -> Result<pb::command_service_client::CommandServiceClient<Channel>> {
        let channel = self.connect_channel().await?;
        Ok(
            pb::command_service_client::CommandServiceClient::new(channel)
                .max_decoding_message_size(MAX_GRPC_RECV_MSG_SIZE_BYTES),
        )
    }

    async fn compliance_client(
        &self,
    ) -> Result<pb::compliance_service_client::ComplianceServiceClient<Channel>> {
        let channel = self.connect_channel().await?;
        Ok(
            pb::compliance_service_client::ComplianceServiceClient::new(channel)
                .max_decoding_message_size(MAX_GRPC_RECV_MSG_SIZE_BYTES),
        )
    }

    async fn response_client(
        &self,
    ) -> Result<pb::response_service_client::ResponseServiceClient<Channel>> {
        let channel = self.connect_channel().await?;
        Ok(
            pb::response_service_client::ResponseServiceClient::new(channel)
                .max_decoding_message_size(MAX_GRPC_RECV_MSG_SIZE_BYTES),
        )
    }

    async fn agent_control_client(
        &self,
    ) -> Result<pb::agent_control_service_client::AgentControlServiceClient<Channel>> {
        let channel = self.connect_channel().await?;
        Ok(
            pb::agent_control_service_client::AgentControlServiceClient::new(channel)
                .max_decoding_message_size(MAX_GRPC_RECV_MSG_SIZE_BYTES),
        )
    }

    async fn agent_service_client(
        &self,
    ) -> Result<pb::agent_service_client::AgentServiceClient<Channel>> {
        let channel = self.connect_channel().await?;
        Ok(pb::agent_service_client::AgentServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_RECV_MSG_SIZE_BYTES))
    }

    pub(super) async fn upload_artifact_grpc(
        &self,
        envelope: &ArtifactUploadEnvelope,
    ) -> Result<ArtifactUploadResult> {
        const ARTIFACT_CHUNK_BYTES: usize = 1 << 20;
        self.with_retry("upload_artifact_grpc", || async {
            let mut client = self.agent_service_client().await?;
            let total_size = envelope.data.len() as u64;
            let mut chunks = Vec::new();
            let mut offset = 0usize;
            let mut sequence = 0i32;
            loop {
                let end = (offset + ARTIFACT_CHUNK_BYTES).min(envelope.data.len());
                let first = offset == 0;
                let last = end >= envelope.data.len();
                chunks.push(pb::ArtifactChunk {
                    agent_id: if first {
                        envelope.agent_id.clone()
                    } else {
                        String::new()
                    },
                    command_id: if first {
                        envelope.command_id.clone()
                    } else {
                        String::new()
                    },
                    artifact_type: if first {
                        envelope.artifact_type.clone()
                    } else {
                        String::new()
                    },
                    filename: if first {
                        envelope.filename.clone()
                    } else {
                        String::new()
                    },
                    sha256: if first {
                        envelope.sha256_hex.clone()
                    } else {
                        String::new()
                    },
                    total_size_bytes: if first { total_size } else { 0 },
                    data: envelope.data[offset..end].to_vec(),
                    sequence,
                    last,
                });
                if last {
                    break;
                }
                offset = end;
                sequence += 1;
            }
            let response = client
                .upload_artifact(tonic::Request::new(iter(chunks)))
                .await
                .context("upload_artifact RPC failed")?
                .into_inner();
            Ok(ArtifactUploadResult {
                accepted: response.accepted,
                artifact_id: response.artifact_id,
                detail: response.detail,
            })
        })
        .await
    }
}

fn dlp_status_from_runtime(runtime: &HeartbeatRuntimeEnvelope) -> pb::DlpStatus {
    let capabilities = runtime
        .dlp_status
        .capabilities
        .iter()
        .filter(|value| matches!(value.as_str(), "file_write" | "audit" | "alert"))
        .cloned()
        .collect();
    pb::DlpStatus {
        bundle_version: String::new(),
        bundle_sha256: String::new(),
        capabilities,
        state: runtime.dlp_status.state.clone(),
        last_error: String::new(),
    }
}

fn fleet_baselines_from_report(report: &pb::BaselineReport) -> Vec<FleetBaselineEnvelope> {
    let mut rows = Vec::new();
    for baseline in &report.baselines {
        let process_key = baseline.process_key.trim().to_string();
        if process_key.is_empty() {
            continue;
        }

        let mut total = 0.0f64;
        let mut distribution = std::collections::HashMap::new();
        for (event_name, count) in &baseline.event_distribution {
            if *count <= 0 {
                continue;
            }
            let count_f = *count as f64;
            total += count_f;
            distribution.insert(event_name.clone(), count_f);
        }
        if total <= f64::EPSILON || distribution.is_empty() {
            continue;
        }
        for value in distribution.values_mut() {
            *value /= total;
        }

        rows.push(FleetBaselineEnvelope {
            process_key,
            median_distribution: distribution,
            agent_count: 0,
            stddev_kl: 0.0,
            source: "grpc_heartbeat".to_string(),
        });
    }
    rows
}

fn bookmarks_from_pb(list: &pb::BookmarkList) -> ZtnaBookmarkListEnvelope {
    ZtnaBookmarkListEnvelope {
        version: list.version.clone(),
        #[allow(deprecated)]
        generated_at_unix: list.generated_at_unix,
        bookmarks: list
            .bookmarks
            .iter()
            .map(|entry| ZtnaBookmarkEnvelope {
                app_id: entry.app_id.clone(),
                name: entry.name.clone(),
                icon: entry.icon.clone(),
                app_type: bookmark_app_type(entry),
                description: entry.description.clone(),
                health_status: entry.health_status.clone(),
                launch_uri: bookmark_launch_uri(entry),
                launcher_supported: bookmark_launcher_supported(entry),
                target_host: bookmark_target_host(entry),
                target_port: bookmark_target_port(entry),
                display_hint: bookmark_display_hint(entry),
                user_hint: bookmark_user_hint(entry),
                credentials: bookmark_credentials(entry),
                policy_decision: bookmark_policy_decision(entry),
                policy_reason: bookmark_policy_reason(entry),
            })
            .collect(),
    }
}

fn bookmark_app_type(entry: &pb::ApplicationBookmark) -> String {
    entry.app_type.clone()
}

fn bookmark_launch_uri(entry: &pb::ApplicationBookmark) -> String {
    #[allow(deprecated)]
    {
        entry.launch_uri.clone()
    }
}

fn bookmark_launcher_supported(entry: &pb::ApplicationBookmark) -> bool {
    #[allow(deprecated)]
    {
        entry.launcher_supported
    }
}

fn bookmark_target_host(entry: &pb::ApplicationBookmark) -> String {
    #[allow(deprecated)]
    {
        entry.target_host.clone()
    }
}

fn bookmark_target_port(entry: &pb::ApplicationBookmark) -> u32 {
    #[allow(deprecated)]
    {
        entry.target_port
    }
}

fn bookmark_display_hint(entry: &pb::ApplicationBookmark) -> String {
    #[allow(deprecated)]
    {
        entry.display_hint.clone()
    }
}

fn bookmark_user_hint(entry: &pb::ApplicationBookmark) -> String {
    #[allow(deprecated)]
    {
        entry.user_hint.clone()
    }
}

fn bookmark_credentials(entry: &pb::ApplicationBookmark) -> Vec<BookmarkCredential> {
    entry
        .credentials
        .iter()
        .map(|cred| BookmarkCredential {
            id: cred.id,
            label: cred.label.clone(),
            username: cred.username.clone(),
            credential_type: cred.credential_type.clone(),
        })
        .collect()
}

fn non_empty_trimmed(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

fn bookmark_policy_decision(entry: &pb::ApplicationBookmark) -> Option<String> {
    non_empty_trimmed(entry.policy_decision.as_deref())
}

fn bookmark_policy_reason(entry: &pb::ApplicationBookmark) -> Option<String> {
    non_empty_trimmed(entry.policy_reason.as_deref())
}

fn map_threat_intel_response(res: pb::ThreatIntelVersion) -> Option<ThreatIntelVersionEnvelope> {
    if res.version.is_empty() {
        return None;
    }

    Some(ThreatIntelVersionEnvelope {
        version: res.version,
        bundle_path: res.bundle_path,
        published_at_unix: res.published_at_unix,
        sigma_count: res.sigma_count,
        yara_count: res.yara_count,
        ioc_count: res.ioc_count,
        cve_count: res.cve_count,
        custom_rule_count: res.custom_rule_count,
        custom_rule_version_hash: res.custom_rule_version_hash,
        bundle_signature_path: res.bundle_signature_path,
        bundle_sha256: res.bundle_sha256,
    })
}

fn map_check_status(raw: &str) -> pb::CheckStatus {
    match raw.trim().to_ascii_lowercase().as_str() {
        "pass" | "ok" | "compliant" => pb::CheckStatus::Pass,
        "fail" | "non_compliant" | "non-compliant" => pb::CheckStatus::Fail,
        "not_applicable" | "na" | "n/a" => pb::CheckStatus::NotApplicable,
        "in_grace" | "grace" => pb::CheckStatus::InGrace,
        _ => pb::CheckStatus::CheckError,
    }
}

fn map_overall_status(overall: &str, fallback: &str) -> pb::ComplianceStatus {
    let candidate = if overall.trim().is_empty() {
        fallback
    } else {
        overall
    };
    match candidate.trim().to_ascii_lowercase().as_str() {
        "pass" | "compliant" | "in_grace" | "grace" => pb::ComplianceStatus::Compliant,
        "fail" | "non_compliant" | "non-compliant" => pb::ComplianceStatus::NonCompliant,
        _ => pb::ComplianceStatus::Error,
    }
}

/// Map a heartbeat ZTNA session onto the proto message. Unknown transports
/// default to WireGuard (proto value 0), the only tunnel the agent installs.
pub(super) fn ztna_session_to_pb(s: &crate::types::HeartbeatZtnaSession) -> pb::ActiveZtnaSession {
    let transport = if s.transport.trim().eq_ignore_ascii_case("tls_fallback")
        || s.transport.trim().eq_ignore_ascii_case("tls")
    {
        pb::ZtnaTransport::TlsFallback
    } else {
        pb::ZtnaTransport::Wireguard
    };
    pb::ActiveZtnaSession {
        session_id: s.session_id.clone(),
        app_id: s.app_id.clone(),
        tunnel_ip: s.tunnel_ip.clone(),
        transport: transport as i32,
        bytes_tx: 0,
        bytes_rx: 0,
        active_connections: s.active_connections,
        tunnel_latency_ms: 0,
        started_at_unix: s.started_at_unix,
    }
}
