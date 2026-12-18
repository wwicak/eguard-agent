use super::*;
use std::sync::{Mutex, OnceLock};

fn env_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

#[test]
fn dlp_event_mapping_preserves_redacted_detail() {
    let event = EventEnvelope {
        agent_id: "agent-dlp".to_string(),
        event_type: "dlp_detection".to_string(),
        severity: "high".to_string(),
        rule_name: "id.nik".to_string(),
        payload_json: r#"{"dlp":{"file_path":"G:\\Data Eguard.7z","process":"WhatsApp.exe","operation":"accessed","detections":[{"rule_id":"id.nik","action":"alert","redacted_evidence":"3174********0001"}]}}"#.to_string(),
        created_at_unix: 42,
    };
    let mapped = to_pb_telemetry_event(&event);
    assert_eq!(mapped.event_type, pb::EventType::DlpDetection as i32);
    match mapped.detail {
        Some(pb::telemetry_event::Detail::DlpDetection(detail)) => {
            assert_eq!(detail.rule_id, "id.nik");
            assert_eq!(detail.redacted_evidence, "3174********0001");
            assert_eq!(detail.action, "alert");
            assert_eq!(detail.file_path, r"G:\Data Eguard.7z");
            assert_eq!(detail.process, "WhatsApp.exe");
            assert_eq!(detail.operation, "accessed");
        }
        other => panic!("expected DLP detail, got {other:?}"),
    }
}

#[test]
// AC-GRP-021 AC-GRP-022 AC-GRP-023
fn event_type_mapping_supports_aliases_and_safe_default() {
    assert_eq!(map_event_type("process_exec"), pb::EventType::ProcessExec);
    assert_eq!(map_event_type("exec"), pb::EventType::ProcessExec);
    assert_eq!(map_event_type("file"), pb::EventType::FileOpen);
    assert_eq!(map_event_type("tcp"), pb::EventType::TcpConnect);
    assert_eq!(map_event_type("dns"), pb::EventType::DnsQuery);
    assert_eq!(map_event_type("module"), pb::EventType::ModuleLoad);
    assert_eq!(map_event_type("login"), pb::EventType::UserLogin);
    assert_eq!(map_event_type("alert"), pb::EventType::Alert);

    assert_eq!(
        map_event_type("unrecognized-event"),
        pb::EventType::ProcessExec
    );
}

#[test]
// AC-GRP-043 AC-GRP-044
fn command_type_mapping_covers_all_enums_and_defaults_to_run_scan() {
    assert_eq!(
        map_command_type(pb::CommandType::IsolateHost as i32),
        "isolate_host"
    );
    assert_eq!(
        map_command_type(pb::CommandType::UnisolateHost as i32),
        "unisolate_host"
    );
    assert_eq!(
        map_command_type(pb::CommandType::RunScan as i32),
        "run_scan"
    );
    assert_eq!(
        map_command_type(pb::CommandType::UpdateRules as i32),
        "update_rules"
    );
    assert_eq!(
        map_command_type(pb::CommandType::ForensicsCollect as i32),
        "forensics_collect"
    );
    assert_eq!(
        map_command_type(pb::CommandType::ConfigChange as i32),
        "config_change"
    );
    assert_eq!(
        map_command_type(pb::CommandType::RestoreQuarantine as i32),
        "restore_quarantine"
    );
    assert_eq!(
        map_command_type(pb::CommandType::Uninstall as i32),
        "uninstall"
    );
    assert_eq!(
        map_command_type(pb::CommandType::EmergencyRulePush as i32),
        "emergency_rule_push"
    );

    assert_eq!(map_command_type(9999), "run_scan");
}

#[test]
// AC-GRP-051 AC-GRP-052
fn response_action_mapping_accepts_aliases_and_defaults_to_kill_process() {
    assert_eq!(map_response_action("kill"), pb::ResponseAction::KillProcess);
    assert_eq!(
        map_response_action("kill_process"),
        pb::ResponseAction::KillProcess
    );
    assert_eq!(
        map_response_action("kill_tree"),
        pb::ResponseAction::KillTree
    );
    assert_eq!(
        map_response_action("quarantine"),
        pb::ResponseAction::QuarantineFile
    );
    assert_eq!(
        map_response_action("quarantine_file"),
        pb::ResponseAction::QuarantineFile
    );
    assert_eq!(
        map_response_action("quarantineonly"),
        pb::ResponseAction::QuarantineFile
    );
    assert_eq!(
        map_response_action("killonly"),
        pb::ResponseAction::KillProcess
    );
    assert_eq!(
        map_response_action("block_execution"),
        pb::ResponseAction::BlockExecution
    );
    assert_eq!(
        map_response_action("block_connection"),
        pb::ResponseAction::BlockConnection
    );
    assert_eq!(
        map_response_action("capture_script"),
        pb::ResponseAction::CaptureScript
    );
    assert_eq!(
        map_response_action("network_isolate"),
        pb::ResponseAction::NetworkIsolate
    );
    assert_eq!(
        map_response_action("auto_isolate"),
        pb::ResponseAction::NetworkIsolate
    );
    assert_eq!(
        map_response_action("playbook_isolate"),
        pb::ResponseAction::NetworkIsolate
    );

    assert_eq!(
        map_response_action("something-unknown"),
        pb::ResponseAction::KillProcess
    );
}

#[test]
fn normalize_response_action_label_preserves_supported_canonical_names() {
    assert_eq!(
        normalize_response_action_label(" killonly "),
        "kill_process"
    );
    assert_eq!(
        normalize_response_action_label("quarantineonly"),
        "quarantine_file"
    );
    assert_eq!(
        normalize_response_action_label("auto_isolate"),
        "network_isolate"
    );
    assert_eq!(
        normalize_response_action_label("playbook_isolate"),
        "network_isolate"
    );
    assert_eq!(
        normalize_response_action_label("restore_quarantine"),
        "restore_quarantine"
    );
}

#[test]
fn restore_quarantine_response_uses_http_fallback() {
    assert!(response_action_requires_http_fallback("restore_quarantine"));
    assert!(!response_action_requires_http_fallback("quarantine_file"));
}

#[test]
// AC-GRP-051
fn response_confidence_mapping_accepts_expected_variants() {
    assert_eq!(
        map_response_confidence("definite"),
        pb::ResponseConfidence::Definite
    );
    assert_eq!(
        map_response_confidence("very_high"),
        pb::ResponseConfidence::VeryHigh
    );
    assert_eq!(
        map_response_confidence("very-high"),
        pb::ResponseConfidence::VeryHigh
    );
    assert_eq!(
        map_response_confidence("high"),
        pb::ResponseConfidence::High
    );
    assert_eq!(
        map_response_confidence("medium"),
        pb::ResponseConfidence::Medium
    );

    assert_eq!(
        map_response_confidence("not-a-confidence"),
        pb::ResponseConfidence::Medium
    );
}

#[test]
// AC-WIRE-006 AC-WIRE-007 AC-WIRE-008 AC-WIRE-009 AC-WIRE-010
fn response_confidence_mapping_handles_low_none_case_whitespace() {
    assert_eq!(map_response_confidence("low"), pb::ResponseConfidence::Low);
    assert_eq!(
        map_response_confidence("none"),
        pb::ResponseConfidence::None
    );
    assert_eq!(
        map_response_confidence("very_high"),
        pb::ResponseConfidence::VeryHigh
    );
    assert_eq!(
        map_response_confidence("VERY_HIGH"),
        pb::ResponseConfidence::VeryHigh
    );
    assert_eq!(
        map_response_confidence("  high  "),
        pb::ResponseConfidence::High
    );
    assert_eq!(
        map_response_confidence("unknown-value"),
        pb::ResponseConfidence::Medium
    );
}

#[test]
// AC-GRP-042 AC-GRP-043
fn server_command_conversion_uses_command_type_mapping() {
    let pb_command = pb::ServerCommand {
        command_id: "cmd-22".to_string(),
        command_type: pb::CommandType::RestoreQuarantine as i32,
        ..pb::ServerCommand::default()
    };

    let out = from_pb_server_command(pb_command);
    assert_eq!(out.command_id, "cmd-22");
    assert_eq!(out.command_type, "restore_quarantine");
    assert_eq!(out.payload_json, "");
}

#[test]
fn server_command_conversion_preserves_isolation_allowlist_fields() {
    let pb_command = pb::ServerCommand {
        command_id: "cmd-isolate".to_string(),
        command_type: pb::CommandType::IsolateHost as i32,
        params: Some(pb::server_command::Params::Isolate(pb::IsolateParams {
            allow_server_connection: true,
            allow_server_ips: vec!["192.168.122.25".to_string(), "103.132.18.221".to_string()],
        })),
        ..pb::ServerCommand::default()
    };

    let out = from_pb_server_command(pb_command);
    assert_eq!(out.command_type, "isolate_host");

    let payload: serde_json::Value =
        serde_json::from_str(&out.payload_json).expect("valid isolate payload json");
    assert_eq!(
        payload
            .get("allow_server_connection")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        payload
            .get("allow_server_ips")
            .and_then(|v| v.as_array())
            .map(|values| values.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>()),
        Some(vec!["192.168.122.25", "103.132.18.221"])
    );
}

#[test]
// AC-PKG-027
fn default_agent_version_prefers_environment_override() {
    let _guard = env_lock().lock().expect("env lock");
    std::env::set_var("EGUARD_AGENT_VERSION", "9.9.9");
    assert_eq!(default_agent_version(), "9.9.9");
    std::env::remove_var("EGUARD_AGENT_VERSION");
    assert_eq!(
        default_agent_version(),
        agent_version::current_agent_version()
    );
}

#[test]
fn server_command_conversion_carries_uninstall_token() {
    let pb_command = pb::ServerCommand {
        command_id: "cmd-uninstall".to_string(),
        command_type: pb::CommandType::Uninstall as i32,
        params: Some(pb::server_command::Params::Uninstall(pb::UninstallParams {
            auth_token: String::new(),
            wipe_data: false,
            uninstall_token: "uninstall-token-value-0001".to_string(),
        })),
        ..pb::ServerCommand::default()
    };

    let out = from_pb_server_command(pb_command);
    assert_eq!(out.command_type, "uninstall");
    let payload: serde_json::Value =
        serde_json::from_str(&out.payload_json).expect("valid uninstall payload json");
    assert_eq!(
        payload.get("uninstall_token").and_then(|v| v.as_str()),
        Some("uninstall-token-value-0001")
    );
}
