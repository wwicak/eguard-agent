use std::time::Duration;

use tokio::time::timeout;
use tracing::{debug, warn};

use grpc_client::ResponseEnvelope;

use super::{
    AgentRuntime, AsyncWorkerResult, PendingControlPlaneSend, PendingResponseReport,
    CONTROL_PLANE_SEND_CONCURRENCY, CONTROL_PLANE_SEND_QUEUE_CAPACITY, RESPONSE_REPORT_CONCURRENCY,
    RESPONSE_REPORT_QUEUE_CAPACITY,
};

const CONTROL_PLANE_SEND_TIMEOUT_MS: u64 = 10_000;

impl AgentRuntime {
    pub(super) fn enqueue_control_plane_send(&mut self, send: PendingControlPlaneSend) {
        let kind = control_plane_send_kind(&send);
        if let Some(existing) = self
            .pending_control_plane_sends
            .iter_mut()
            .find(|existing| control_plane_send_kind(existing) == kind)
        {
            if existing == &send {
                return;
            }
            *existing = send;
            self.metrics.control_plane_send_replaced_total = self
                .metrics
                .control_plane_send_replaced_total
                .saturating_add(1);
            return;
        }

        if self.pending_control_plane_sends.len() >= CONTROL_PLANE_SEND_QUEUE_CAPACITY {
            warn!(
                queue_depth = self.pending_control_plane_sends.len(),
                capacity = CONTROL_PLANE_SEND_QUEUE_CAPACITY,
                "control-plane send queue reached capacity; dropping oldest pending send"
            );
            self.pending_control_plane_sends.pop_front();
            self.metrics.control_plane_send_dropped_total = self
                .metrics
                .control_plane_send_dropped_total
                .saturating_add(1);
        }

        debug!(
            kind,
            queue_depth = self.pending_control_plane_sends.len() + 1,
            "queued control-plane send"
        );
        self.pending_control_plane_sends.push_back(send);
    }

    pub(super) fn enqueue_response_report(&mut self, envelope: ResponseEnvelope) {
        if self.pending_response_reports.len() >= RESPONSE_REPORT_QUEUE_CAPACITY {
            warn!(
                queue_depth = self.pending_response_reports.len(),
                capacity = RESPONSE_REPORT_QUEUE_CAPACITY,
                "response report queue reached capacity; dropping oldest pending report"
            );
            self.pending_response_reports.pop_front();
            self.metrics.response_report_dropped_total =
                self.metrics.response_report_dropped_total.saturating_add(1);
        }

        self.pending_response_reports
            .push_back(PendingResponseReport { envelope });
    }

    pub(super) fn drive_async_workers(&mut self) {
        self.collect_control_plane_send_results();
        self.collect_response_report_results();
        self.dispatch_control_plane_send_tasks();
        self.dispatch_response_report_tasks();
    }

    fn collect_control_plane_send_results(&mut self) {
        while let Some(joined) = self.control_plane_send_tasks.try_join_next() {
            match joined {
                Ok(AsyncWorkerResult::ControlPlaneSend {
                    kind,
                    error,
                    policy_update,
                }) => {
                    if let Some(policy) = policy_update {
                        self.apply_policy_from_server(policy);
                    }
                    if let Some(err) = error {
                        warn!(kind, error = %err, "control-plane async send failed");
                    } else {
                        debug!(kind, "control-plane async send completed");
                    }
                }
                Ok(AsyncWorkerResult::ResponseReport { .. }) => {}
                Err(err) => {
                    warn!(error = %err, "control-plane async worker task join failed");
                }
            }
        }
    }

    fn collect_response_report_results(&mut self) {
        while let Some(joined) = self.response_report_tasks.try_join_next() {
            match joined {
                Ok(AsyncWorkerResult::ResponseReport { action_type, error }) => {
                    if let Some(err) = error {
                        warn!(action_type = %action_type, error = %err, "response report async send failed");
                    }
                }
                Ok(AsyncWorkerResult::ControlPlaneSend { .. }) => {}
                Err(err) => {
                    warn!(error = %err, "response report async worker task join failed");
                }
            }
        }
    }

    fn dispatch_control_plane_send_tasks(&mut self) {
        if !self.client.is_online() {
            return;
        }

        while self.control_plane_send_tasks.len() < CONTROL_PLANE_SEND_CONCURRENCY {
            let Some(send) = self.pending_control_plane_sends.pop_front() else {
                break;
            };

            let kind = control_plane_send_kind(&send);
            debug!(
                kind,
                in_flight = self.control_plane_send_tasks.len() + 1,
                "dispatching control-plane send"
            );
            let client = self.client.clone();
            self.control_plane_send_tasks.spawn(async move {
                run_control_plane_send_with_timeout(
                    client,
                    send,
                    Duration::from_millis(CONTROL_PLANE_SEND_TIMEOUT_MS),
                )
                .await
            });
        }
    }

    fn dispatch_response_report_tasks(&mut self) {
        if !self.client.is_online() {
            return;
        }

        while self.response_report_tasks.len() < RESPONSE_REPORT_CONCURRENCY {
            let Some(report) = self.pending_response_reports.pop_front() else {
                break;
            };

            let client = self.client.clone();
            self.response_report_tasks.spawn(async move {
                let action_type = report.envelope.action_type.clone();
                let error = client
                    .send_response(&report.envelope)
                    .await
                    .err()
                    .map(|err| err.to_string());
                AsyncWorkerResult::ResponseReport { action_type, error }
            });
        }
    }
}

async fn run_control_plane_send_with_timeout(
    client: grpc_client::Client,
    send: PendingControlPlaneSend,
    timeout_duration: Duration,
) -> AsyncWorkerResult {
    let kind = control_plane_send_kind(&send);
    match timeout(timeout_duration, run_control_plane_send(client, send)).await {
        Ok((error, policy_update)) => AsyncWorkerResult::ControlPlaneSend {
            kind,
            error,
            policy_update,
        },
        Err(_) => AsyncWorkerResult::ControlPlaneSend {
            kind,
            error: Some(format!(
                "control-plane send timed out after {}ms",
                timeout_duration.as_millis()
            )),
            policy_update: None,
        },
    }
}

async fn run_control_plane_send(
    client: grpc_client::Client,
    send: PendingControlPlaneSend,
) -> (Option<String>, Option<grpc_client::PolicyEnvelope>) {
    match send {
        PendingControlPlaneSend::Heartbeat {
            agent_id,
            compliance_status,
            config_version,
            baseline_status,
            runtime,
        } => match client
            .send_heartbeat_with_runtime_config(
                &agent_id,
                &compliance_status,
                &config_version,
                &baseline_status,
                Some(&runtime),
            )
            .await
        {
            Ok(policy) => (None, policy),
            Err(err) => (Some(err.to_string()), None),
        },
        PendingControlPlaneSend::Compliance { envelope } => (
            client
                .send_compliance(&envelope)
                .await
                .err()
                .map(|err| err.to_string()),
            None,
        ),
        PendingControlPlaneSend::Inventory { envelope } => (
            client
                .send_inventory(&envelope)
                .await
                .err()
                .map(|err| err.to_string()),
            None,
        ),
    }
}

fn control_plane_send_kind(send: &PendingControlPlaneSend) -> &'static str {
    match send {
        PendingControlPlaneSend::Heartbeat { .. } => "heartbeat",
        PendingControlPlaneSend::Compliance { .. } => "compliance",
        PendingControlPlaneSend::Inventory { .. } => "inventory",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AgentConfig;
    use grpc_client::{
        ComplianceEnvelope, HeartbeatAgentStatusEnvelope, HeartbeatResourceUsageEnvelope,
        HeartbeatRuntimeEnvelope, InventoryEnvelope,
    };

    fn new_runtime() -> AgentRuntime {
        let mut cfg = AgentConfig::default();
        cfg.offline_buffer_backend = "memory".to_string();
        cfg.server_addr = "127.0.0.1:1".to_string();
        cfg.self_protection_integrity_check_interval_secs = 0;
        AgentRuntime::new(cfg).expect("runtime")
    }

    fn heartbeat_send(config_version: &str, baseline_status: &str) -> PendingControlPlaneSend {
        PendingControlPlaneSend::Heartbeat {
            agent_id: "agent-1".to_string(),
            compliance_status: "ok".to_string(),
            config_version: config_version.to_string(),
            baseline_status: baseline_status.to_string(),
            runtime: HeartbeatRuntimeEnvelope {
                ztna_sessions: Vec::new(),
                status: HeartbeatAgentStatusEnvelope {
                    mode: "active".to_string(),
                    ..HeartbeatAgentStatusEnvelope::default()
                },
                resource_usage: HeartbeatResourceUsageEnvelope::default(),
                buffered_events: 1,
                dlp_status: Default::default(),
            },
        }
    }

    fn compliance_send(status: &str) -> PendingControlPlaneSend {
        PendingControlPlaneSend::Compliance {
            envelope: ComplianceEnvelope {
                agent_id: "agent-1".to_string(),
                policy_id: "default".to_string(),
                policy_version: "v1".to_string(),
                checked_at_unix: 1_700_000_000,
                overall_status: status.to_string(),
                checks: Vec::new(),
                policy_hash: "hash".to_string(),
                schema_version: "1".to_string(),
                check_type: "overall".to_string(),
                status: status.to_string(),
                detail: status.to_string(),
                expected_value: "ok".to_string(),
                actual_value: status.to_string(),
            },
        }
    }

    fn response_report(action_type: &str) -> ResponseEnvelope {
        ResponseEnvelope {
            agent_id: "agent-1".to_string(),
            action_type: action_type.to_string(),
            confidence: "high".to_string(),
            success: true,
            error_message: String::new(),
            detection_layers: vec!["l5_ml".to_string()],
            target_process: "proc".to_string(),
            target_pid: 42,
            rule_name: "rule-a".to_string(),
            threat_category: "malware".to_string(),
            file_path: None,
            quarantine_path: None,
            sha256: None,
            file_size: 0,
            killed_pids: Vec::new(),
        }
    }

    #[test]
    fn enqueue_control_plane_send_same_payload_is_noop_for_replacement_counter() {
        let mut runtime = new_runtime();

        let heartbeat = heartbeat_send("cfg-old", "learning");
        runtime.enqueue_control_plane_send(heartbeat.clone());
        runtime.enqueue_control_plane_send(heartbeat);

        assert_eq!(runtime.pending_control_plane_sends.len(), 1);
        assert_eq!(runtime.metrics.control_plane_send_replaced_total, 0);
    }

    #[test]
    fn enqueue_control_plane_send_replaces_heartbeat_payload_without_queue_growth() {
        let mut runtime = new_runtime();

        runtime.enqueue_control_plane_send(heartbeat_send("cfg-old", "learning"));
        runtime.enqueue_control_plane_send(heartbeat_send("cfg-new", "active"));

        assert_eq!(runtime.pending_control_plane_sends.len(), 1);
        assert_eq!(runtime.metrics.control_plane_send_replaced_total, 1);
        let heartbeat = runtime
            .pending_control_plane_sends
            .front()
            .expect("queued heartbeat");
        match heartbeat {
            PendingControlPlaneSend::Heartbeat {
                config_version,
                baseline_status,
                ..
            } => {
                assert_eq!(config_version, "cfg-new");
                assert_eq!(baseline_status, "active");
            }
            other => panic!(
                "expected heartbeat send, got {}",
                control_plane_send_kind(other)
            ),
        }
    }

    #[test]
    fn enqueue_control_plane_send_replaces_only_matching_kind() {
        let mut runtime = new_runtime();

        runtime.enqueue_control_plane_send(heartbeat_send("cfg-old", "learning"));
        runtime.enqueue_control_plane_send(compliance_send("warn"));
        runtime.enqueue_control_plane_send(heartbeat_send("cfg-new", "active"));
        runtime.enqueue_control_plane_send(PendingControlPlaneSend::Inventory {
            envelope: InventoryEnvelope {
                agent_id: "agent-1".to_string(),
                os_type: "linux".to_string(),
                os_version: String::new(),
                kernel_version: String::new(),
                hostname: "host".to_string(),
                device_model: String::new(),
                device_serial: String::new(),
                user: String::new(),
                ownership: String::new(),
                disk_encrypted: false,
                jailbreak_detected: false,
                root_detected: false,
                mac: String::new(),
                ip_address: String::new(),
                collected_at_unix: 1_700_000_010,
                attributes: std::collections::HashMap::new(),
            },
        });

        assert_eq!(runtime.pending_control_plane_sends.len(), 3);
        assert_eq!(runtime.metrics.control_plane_send_replaced_total, 1);
        assert!(matches!(
            runtime.pending_control_plane_sends.get(0),
            Some(PendingControlPlaneSend::Heartbeat {
                config_version,
                baseline_status,
                ..
            }) if config_version == "cfg-new" && baseline_status == "active"
        ));
        assert!(matches!(
            runtime.pending_control_plane_sends.get(1),
            Some(PendingControlPlaneSend::Compliance { envelope }) if envelope.status == "warn"
        ));
        assert!(matches!(
            runtime.pending_control_plane_sends.get(2),
            Some(PendingControlPlaneSend::Inventory { envelope }) if envelope.hostname == "host"
        ));
    }

    #[test]
    fn queue_capacity_drop_increments_send_dropped_counter() {
        let mut runtime = new_runtime();
        runtime.pending_control_plane_sends.clear();
        runtime.metrics.control_plane_send_dropped_total = 0;

        for i in 0..CONTROL_PLANE_SEND_QUEUE_CAPACITY {
            runtime
                .pending_control_plane_sends
                .push_back(heartbeat_send(&format!("cfg-{i}"), "learning"));
        }

        runtime.enqueue_control_plane_send(compliance_send("warn"));

        assert_eq!(
            runtime.pending_control_plane_sends.len(),
            CONTROL_PLANE_SEND_QUEUE_CAPACITY
        );
        assert_eq!(runtime.metrics.control_plane_send_dropped_total, 1);
        assert!(matches!(
            runtime.pending_control_plane_sends.back(),
            Some(PendingControlPlaneSend::Compliance { envelope }) if envelope.status == "warn"
        ));
    }

    #[tokio::test]
    async fn control_plane_send_timeout_bounds_hung_heartbeat_send() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock control-plane server");
        let addr = listener.local_addr().expect("mock control-plane addr");
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("accept client");
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let client = grpc_client::Client::new(addr.to_string());
        let started = std::time::Instant::now();
        let result = run_control_plane_send_with_timeout(
            client,
            heartbeat_send("cfg-timeout", "learning"),
            Duration::from_millis(100),
        )
        .await;
        let elapsed = started.elapsed();

        match result {
            AsyncWorkerResult::ControlPlaneSend {
                kind,
                error,
                policy_update,
            } => {
                assert_eq!(kind, "heartbeat");
                assert!(policy_update.is_none());
                let error = error.expect("timeout error");
                assert!(
                    error.contains("timed out after 100ms"),
                    "unexpected error: {error}"
                );
            }
            other => panic!("expected control-plane send result, got {:?}", other),
        }
        assert!(
            elapsed < Duration::from_secs(1),
            "control-plane send timeout should bound hung requests, elapsed={elapsed:?}"
        );

        server.abort();
    }

    #[test]
    fn queue_capacity_drop_increments_response_report_dropped_counter() {
        let mut runtime = new_runtime();
        runtime.pending_response_reports.clear();
        runtime.metrics.response_report_dropped_total = 0;

        for i in 0..RESPONSE_REPORT_QUEUE_CAPACITY {
            runtime
                .pending_response_reports
                .push_back(PendingResponseReport {
                    envelope: response_report(&format!("action-{i}")),
                });
        }

        runtime.enqueue_response_report(response_report("action-new"));

        assert_eq!(
            runtime.pending_response_reports.len(),
            RESPONSE_REPORT_QUEUE_CAPACITY
        );
        assert_eq!(runtime.metrics.response_report_dropped_total, 1);
        assert_eq!(
            runtime
                .pending_response_reports
                .back()
                .expect("queued response report")
                .envelope
                .action_type,
            "action-new"
        );
    }
}
