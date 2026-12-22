use std::collections::HashMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportMode {
    Http,
    Grpc,
}

impl TransportMode {
    pub fn parse(raw: &str) -> Self {
        raw.parse().unwrap_or(Self::Http)
    }
}

impl std::str::FromStr for TransportMode {
    type Err = std::convert::Infallible;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "grpc" | "tonic" => Ok(Self::Grpc),
            _ => Ok(Self::Http),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventEnvelope {
    pub agent_id: String,
    pub event_type: String,
    pub severity: String,
    pub rule_name: String,
    pub payload_json: String,
    pub created_at_unix: i64,
}

impl EventEnvelope {
    /// Convenience constructor with info severity (used for non-detection events).
    pub fn info(
        agent_id: String,
        event_type: String,
        payload_json: String,
        created_at_unix: i64,
    ) -> Self {
        Self {
            agent_id,
            event_type,
            severity: "info".to_string(),
            rule_name: String::new(),
            payload_json,
            created_at_unix,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandEnvelope {
    pub command_id: String,
    pub command_type: String,
    pub payload_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollmentEnvelope {
    pub agent_id: String,
    pub mac: String,
    pub hostname: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrollment_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct EnrollmentResultEnvelope {
    pub agent_id: String,
    #[serde(default)]
    pub signed_certificate: Vec<u8>,
    #[serde(default)]
    pub ca_certificate: Vec<u8>,
    #[serde(default)]
    pub initial_policy: String,
    /// Empty when the server issued no token for this request.
    #[serde(default)]
    pub agent_api_token: String,
}

impl std::fmt::Debug for EnrollmentResultEnvelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrollmentResultEnvelope")
            .field("agent_id", &self.agent_id)
            .field("signed_certificate_len", &self.signed_certificate.len())
            .field("ca_certificate_len", &self.ca_certificate.len())
            .field("initial_policy", &self.initial_policy)
            .field("agent_api_token_issued", &!self.agent_api_token.is_empty())
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ComplianceCheckEnvelope {
    pub check_type: String,
    pub status: String,
    #[serde(default)]
    pub actual_value: String,
    #[serde(default)]
    pub expected_value: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub auto_remediated: bool,
    #[serde(default)]
    pub remediation_detail: String,
    #[serde(default)]
    pub check_id: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub evidence_json: String,
    #[serde(default)]
    pub evidence_source: String,
    #[serde(default)]
    pub collected_at_unix: i64,
    #[serde(default)]
    pub grace_expires_at_unix: i64,
    #[serde(default)]
    pub remediation_action_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ComplianceEnvelope {
    pub agent_id: String,
    pub policy_id: String,
    #[serde(default)]
    pub policy_version: String,
    #[serde(default)]
    pub checked_at_unix: i64,
    #[serde(default)]
    pub overall_status: String,
    #[serde(default)]
    pub checks: Vec<ComplianceCheckEnvelope>,
    #[serde(default)]
    pub policy_hash: String,
    #[serde(default)]
    pub schema_version: String,
    pub check_type: String,
    pub status: String,
    pub detail: String,
    pub expected_value: String,
    pub actual_value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InventoryEnvelope {
    pub agent_id: String,
    #[serde(default)]
    pub os_type: String,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub kernel_version: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub device_model: String,
    #[serde(default)]
    pub device_serial: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub ownership: String,
    #[serde(default)]
    pub disk_encrypted: bool,
    #[serde(default)]
    pub jailbreak_detected: bool,
    #[serde(default)]
    pub root_detected: bool,
    #[serde(default)]
    pub mac: String,
    #[serde(default)]
    pub ip_address: String,
    #[serde(default)]
    pub collected_at_unix: i64,
    #[serde(default)]
    pub attributes: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    pub agent_id: String,
    pub action_type: String,
    pub confidence: String,
    pub success: bool,
    pub error_message: String,
    #[serde(default)]
    pub detection_layers: Vec<String>,
    #[serde(default)]
    pub target_process: String,
    #[serde(default)]
    pub target_pid: u32,
    #[serde(default)]
    pub rule_name: String,
    #[serde(default)]
    pub threat_category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default)]
    pub file_size: u64,
    #[serde(default)]
    pub killed_pids: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct HeartbeatAgentStatusEnvelope {
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub autonomous_response_enabled: bool,
    #[serde(default)]
    pub active_sigma_rules: i64,
    #[serde(default)]
    pub active_yara_rules: i64,
    #[serde(default)]
    pub active_ioc_entries: i64,
    #[serde(default)]
    pub last_detection: String,
    #[serde(default)]
    pub last_response_action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct HeartbeatResourceUsageEnvelope {
    #[serde(default)]
    pub cpu_percent: f64,
    #[serde(default)]
    pub memory_rss_bytes: i64,
    #[serde(default)]
    pub disk_usage_bytes: i64,
    #[serde(default)]
    pub events_per_second: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct DlpStatusEnvelope {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub scanner_loaded: bool,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct HeartbeatRuntimeEnvelope {
    #[serde(default)]
    pub ztna_sessions: Vec<HeartbeatZtnaSession>,
    #[serde(default)]
    pub status: HeartbeatAgentStatusEnvelope,
    #[serde(default)]
    pub resource_usage: HeartbeatResourceUsageEnvelope,
    #[serde(default)]
    pub buffered_events: i64,
    #[serde(default)]
    pub dlp_status: DlpStatusEnvelope,
}

/// One active ZTNA session as reported in the agent heartbeat.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct HeartbeatZtnaSession {
    pub session_id: String,
    pub app_id: String,
    pub tunnel_ip: String,
    pub transport: String,
    pub active_connections: i32,
    pub started_at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatIntelVersionEnvelope {
    pub version: String,
    pub bundle_path: String,
    #[serde(default)]
    pub published_at_unix: i64,
    pub sigma_count: i64,
    pub yara_count: i64,
    pub ioc_count: i64,
    pub cve_count: i64,
    #[serde(default)]
    pub custom_rule_count: i64,
    #[serde(default)]
    pub custom_rule_version_hash: String,
    #[serde(default)]
    pub bundle_signature_path: String,
    #[serde(default)]
    pub bundle_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ZtnaBookmarkEnvelope {
    #[serde(default)]
    pub app_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub icon: String,
    #[serde(default)]
    pub app_type: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub health_status: String,
    #[serde(default)]
    pub launch_uri: String,
    #[serde(default)]
    pub launcher_supported: bool,
    #[serde(default)]
    pub target_host: String,
    #[serde(default)]
    pub target_port: u32,
    #[serde(default)]
    pub display_hint: String,
    #[serde(default)]
    pub user_hint: String,
    #[serde(default)]
    pub credentials: Vec<BookmarkCredential>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_decision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct BookmarkCredential {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub credential_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ZtnaBookmarkListEnvelope {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub generated_at_unix: i64,
    #[serde(default)]
    pub bookmarks: Vec<ZtnaBookmarkEnvelope>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CertificatePolicyEnvelope {
    #[serde(default)]
    pub pinned_ca_sha256: String,
    #[serde(default)]
    pub rotate_before_expiry_days: i32,
    #[serde(default)]
    pub seamless_rotation: bool,
    #[serde(default)]
    pub require_client_cert_for_all_rpcs_except_enroll: bool,
    #[serde(default)]
    pub grpc_max_recv_msg_size_bytes: i32,
    #[serde(default)]
    pub grpc_port: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PolicyEnvelope {
    #[serde(default)]
    pub policy_id: String,
    #[serde(default)]
    pub config_version: String,
    #[serde(default)]
    pub policy_json: String,
    #[serde(default)]
    pub certificate_policy: Option<CertificatePolicyEnvelope>,
    #[serde(default)]
    pub policy_version: String,
    #[serde(default)]
    pub policy_hash: String,
    #[serde(default)]
    pub policy_signature: String,
    #[serde(default)]
    pub schema_version: String,
    #[serde(default)]
    pub issued_at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetBaselineEnvelope {
    pub process_key: String,
    pub median_distribution: HashMap<String, f64>,
    pub agent_count: i64,
    pub stddev_kl: f64,
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineProfileEnvelope {
    pub process_key: String,
    pub event_distribution: HashMap<String, f64>,
    pub sample_count: i64,
    #[serde(default)]
    pub entropy_threshold: f64,
    #[serde(default)]
    pub learned_at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TlsConfig {
    pub cert_path: String,
    pub key_path: String,
    pub ca_path: String,
    #[serde(default)]
    pub pinned_ca_sha256: Option<String>,
    #[serde(default)]
    pub ca_pin_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerState {
    pub persistence_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IocSignal {
    pub ioc_value: String,
    pub ioc_type: String,
    pub confidence: String,
    pub first_seen_unix: i64,
    pub event_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IocSignalBatch {
    pub agent_id: String,
    pub signals: Vec<IocSignal>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CampaignAlert {
    pub ioc_value: String,
    pub ioc_type: String,
    pub host_count: u32,
    pub severity: String,
    #[serde(default)]
    pub first_seen_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CampaignAlertResponse {
    #[serde(default)]
    pub campaigns: Vec<CampaignAlert>,
}

/// Evidence artifact (forensics snapshot, memory dump) staged for upload to
/// the server over AgentService.UploadArtifact.
#[derive(Debug, Clone, Default)]
pub struct ArtifactUploadEnvelope {
    pub agent_id: String,
    pub command_id: String,
    pub artifact_type: String,
    pub filename: String,
    pub sha256_hex: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct ArtifactUploadResult {
    pub accepted: bool,
    pub artifact_id: String,
    pub detail: String,
}

#[cfg(test)]
mod tests;
