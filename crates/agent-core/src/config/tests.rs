use super::bootstrap::parse_bootstrap_config;
use super::crypto::{encrypt_agent_config_for_tests, encrypt_agent_config_for_tests_legacy};
use super::file::{apply_response_policy, FileResponsePolicy};
use super::paths::{
    expected_config_files, expected_data_paths, remove_bootstrap_config, resolve_bootstrap_path,
    resolve_config_path,
};
use super::util::{format_server_addr, has_explicit_port, parse_bool, parse_cap_mb};
use super::{AgentConfig, AgentMode};
use response::ResponsePolicy;
use std::io::Write;

fn env_lock() -> &'static std::sync::Mutex<()> {
    crate::test_support::env_lock()
}

fn clear_env() {
    let vars = [
        "EGUARD_AGENT_CONFIG",
        "EGUARD_BOOTSTRAP_CONFIG",
        "EGUARD_LAST_KNOWN_AGENT_CONFIG",
        "EGUARD_AGENT_ID",
        "EGUARD_SERVER_ADDR",
        "EGUARD_SERVER",
        "EGUARD_SERVER_ADDR_FORCE",
        "EGUARD_AGENT_MODE",
        "EGUARD_TRANSPORT_MODE",
        "EGUARD_TRANSPORT",
        "EGUARD_ENROLLMENT_TOKEN",
        "EGUARD_ZTNA_CONTROLLER_BASE_URL",
        "EGUARD_TENANT_ID",
        "EGUARD_AUTONOMOUS_RESPONSE",
        "EGUARD_RESPONSE_DRY_RUN",
        "EGUARD_RESPONSE_MAX_KILLS_PER_MINUTE",
        "EGUARD_RESPONSE_AUTO_ISOLATION_ENABLED",
        "EGUARD_RESPONSE_AUTO_ISOLATION_MIN_INCIDENTS",
        "EGUARD_RESPONSE_AUTO_ISOLATION_WINDOW_SECS",
        "EGUARD_RESPONSE_AUTO_ISOLATION_MAX_PER_HOUR",
        "EGUARD_BUFFER_BACKEND",
        "EGUARD_BUFFER_PATH",
        "EGUARD_BUFFER_CAP_MB",
        "EGUARD_TLS_CERT",
        "EGUARD_TLS_KEY",
        "EGUARD_TLS_CA",
        "EGUARD_TLS_PINNED_CA_SHA256",
        "EGUARD_TLS_CA_PIN_PATH",
        "EGUARD_TLS_ROTATE_BEFORE_DAYS",
        "EGUARD_POLICY_REFRESH_INTERVAL_SECS",
        "EGUARD_RULE_BUNDLE_PUBKEY",
        "EGUARD_MACHINE_ID_PATH",
        "EGUARD_CONFIG_TPM2_SEAL",
        "EGUARD_CONFIG_KEY_SEED_PATH",
        "EGUARD_KERNEL_INTEGRITY_ENABLED",
        "EGUARD_KERNEL_INTEGRITY_INTERVAL_SECS",
        "EGUARD_KERNEL_INTEGRITY_PROC_MODULES_PATH",
        "EGUARD_KERNEL_INTEGRITY_SYS_MODULES_PATH",
        "EGUARD_KERNEL_INTEGRITY_KPROBE_EVENTS_PATH",
        "EGUARD_KERNEL_INTEGRITY_TRACER_PATH",
        "EGUARD_KERNEL_INTEGRITY_FTRACE_FILTER_PATH",
        "EGUARD_KERNEL_INTEGRITY_LSM_PATH",
        "EGUARD_KERNEL_INTEGRITY_BPF_FS_PATH",
    ];
    for v in vars {
        std::env::remove_var(v);
    }
}

#[test]
// AC-CFG-004 AC-CFG-010 AC-CFG-013 AC-CFG-017 AC-CFG-020
fn file_config_is_loaded() {
    let _guard = env_lock().lock().expect("env lock");
    clear_env();

    let path = std::env::temp_dir().join(format!(
        "eguard-agent-config-{}.toml",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default()
    ));

    let mut f = std::fs::File::create(&path).expect("create file");
    writeln!(
            f,
            "[agent]\nserver_addr=\"10.0.0.1:50052\"\nmode=\"active\"\n[transport]\nmode=\"grpc\"\n[response]\nautonomous_response=true\ndry_run=true\n[response.high]\nkill=true\nquarantine=false\ncapture_script=true\n[response.rate_limit]\nmax_kills_per_minute=21\n[response.auto_isolation]\nenabled=true\nmin_incidents_in_window=4\nwindow_secs=180\nmax_isolations_per_hour=6\n[storage]\nbackend=\"memory\"\ncap_mb=10\n[detection]\nbundle_public_key=\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\""
        )
        .expect("write file");

    std::env::set_var("EGUARD_AGENT_CONFIG", &path);
    let cfg = AgentConfig::load().expect("load config");

    assert_eq!(cfg.server_addr, "10.0.0.1:50052");
    assert!(matches!(cfg.mode, AgentMode::Active));
    assert!(cfg.response.autonomous_response);
    assert!(cfg.response.dry_run);
    assert!(cfg.response.high.kill);
    assert!(!cfg.response.high.quarantine);
    assert!(cfg.response.high.capture_script);
    assert_eq!(cfg.response.max_kills_per_minute, 21);
    assert!(cfg.response.auto_isolation.enabled);
    assert_eq!(cfg.response.auto_isolation.min_incidents_in_window, 4);
    assert_eq!(cfg.response.auto_isolation.window_secs, 180);
    assert_eq!(cfg.response.auto_isolation.max_isolations_per_hour, 6);
    assert_eq!(cfg.transport_mode, "grpc");
    assert_eq!(
        cfg.detection_bundle_public_key.as_deref(),
        Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    );
    assert_eq!(cfg.offline_buffer_backend, "memory");
    assert_eq!(cfg.offline_buffer_cap_bytes, 10 * 1024 * 1024);

    clear_env();
    let _ = std::fs::remove_file(path);
}

#[test]
// AC-ATP-095 AC-ATP-096
fn encrypted_file_config_is_loaded_with_machine_id_key() {
    let _guard = env_lock().lock().expect("env lock");
    clear_env();

    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let config_path =
        std::env::temp_dir().join(format!("eguard-agent-config-encrypted-{suffix}.toml"));
    let machine_id_path =
        std::env::temp_dir().join(format!("eguard-agent-machine-id-encrypted-{suffix}.txt"));
    let key_seed_path =
        std::env::temp_dir().join(format!("eguard-agent-config-key-seed-{suffix}.bin"));

    let plaintext = "[agent]\nserver_addr=\"10.8.8.8:50052\"\n[transport]\nmode=\"grpc\"\n";
    let encrypted = encrypt_agent_config_for_tests(plaintext, "machine-a", None, [7u8; 12])
        .expect("encrypt config for tests");

    std::fs::write(&config_path, encrypted).expect("write encrypted config");
    std::fs::write(&machine_id_path, "machine-a\n").expect("write machine id");
    std::fs::write(&key_seed_path, b"test-config-key-seed").expect("write key seed");

    std::env::set_var("EGUARD_AGENT_CONFIG", &config_path);
    std::env::set_var("EGUARD_MACHINE_ID_PATH", &machine_id_path);
    std::env::set_var("EGUARD_CONFIG_KEY_SEED_PATH", &key_seed_path);
    let cfg = AgentConfig::load().expect("load encrypted config");

    assert_eq!(cfg.server_addr, "10.8.8.8:50052");
    assert_eq!(cfg.transport_mode, "grpc");

    clear_env();
    let _ = std::fs::remove_file(config_path);
    let _ = std::fs::remove_file(machine_id_path);
    let _ = std::fs::remove_file(key_seed_path);
}

#[test]
// AC-ATP-095 AC-ATP-097
fn encrypted_file_config_fails_when_authentication_fails() {
    let _guard = env_lock().lock().expect("env lock");
    clear_env();

    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let config_path =
        std::env::temp_dir().join(format!("eguard-agent-config-encrypted-fail-{suffix}.toml"));
    let machine_id_path = std::env::temp_dir().join(format!(
        "eguard-agent-machine-id-encrypted-fail-{suffix}.txt"
    ));
    let key_seed_path =
        std::env::temp_dir().join(format!("eguard-agent-config-key-seed-fail-{suffix}.bin"));

    let plaintext = "[agent]\nserver_addr=\"10.7.7.7:50052\"\n";
    let encrypted = encrypt_agent_config_for_tests(plaintext, "machine-a", None, [8u8; 12])
        .expect("encrypt config for tests");

    std::fs::write(&config_path, encrypted).expect("write encrypted config");
    std::fs::write(&machine_id_path, "machine-b\n").expect("write machine id");
    std::fs::write(&key_seed_path, b"test-config-key-seed").expect("write key seed");

    std::env::set_var("EGUARD_AGENT_CONFIG", &config_path);
    std::env::set_var("EGUARD_MACHINE_ID_PATH", &machine_id_path);
    std::env::set_var("EGUARD_CONFIG_KEY_SEED_PATH", &key_seed_path);
    let err = AgentConfig::load().expect_err("decryption auth failure must fail startup");
    let err_text = err.to_string();
    assert!(
        err_text.contains("failed decrypting encrypted agent config")
            || err_text.contains("failed reading config file"),
        "unexpected error: {err_text}"
    );

    clear_env();
    let _ = std::fs::remove_file(config_path);
    let _ = std::fs::remove_file(machine_id_path);
    let _ = std::fs::remove_file(key_seed_path);
}

#[test]
// AC-ATP-095 legacy compatibility
fn encrypted_file_config_legacy_key_is_still_accepted() {
    let _guard = env_lock().lock().expect("env lock");
    clear_env();

    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let config_path = std::env::temp_dir().join(format!(
        "eguard-agent-config-encrypted-legacy-{suffix}.toml"
    ));
    let machine_id_path = std::env::temp_dir().join(format!(
        "eguard-agent-machine-id-encrypted-legacy-{suffix}.txt"
    ));
    let key_seed_path =
        std::env::temp_dir().join(format!("eguard-agent-config-key-seed-legacy-{suffix}.bin"));

    let plaintext = "[agent]\nserver_addr=\"10.6.6.6:50052\"\n";
    let encrypted = encrypt_agent_config_for_tests_legacy(plaintext, "machine-a", None, [9u8; 12])
        .expect("encrypt config with legacy key");

    std::fs::write(&config_path, encrypted).expect("write encrypted config");
    std::fs::write(&machine_id_path, "machine-a\n").expect("write machine id");
    std::fs::write(&key_seed_path, b"different-seed-material").expect("write key seed");

    std::env::set_var("EGUARD_AGENT_CONFIG", &config_path);
    std::env::set_var("EGUARD_MACHINE_ID_PATH", &machine_id_path);
    std::env::set_var("EGUARD_CONFIG_KEY_SEED_PATH", &key_seed_path);

    let cfg = AgentConfig::load().expect("load legacy encrypted config");
    assert_eq!(cfg.server_addr, "10.6.6.6:50052");

    clear_env();
    let _ = std::fs::remove_file(config_path);
    let _ = std::fs::remove_file(machine_id_path);
    let _ = std::fs::remove_file(key_seed_path);
}

#[test]
// AC-CFG-004
fn env_overrides_file_config() {
    let _guard = env_lock().lock().expect("env lock");
    clear_env();

    let path = std::env::temp_dir().join(format!(
        "eguard-agent-config-{}.toml",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default()
    ));

    let mut f = std::fs::File::create(&path).expect("create file");
    writeln!(f, "[agent]\nserver_addr=\"10.0.0.1:50052\"").expect("write file");

    std::env::set_var("EGUARD_AGENT_CONFIG", &path);
    std::env::set_var("EGUARD_SERVER_ADDR", "10.9.9.9:50052");
    std::env::set_var("EGUARD_SERVER_ADDR_FORCE", "true");
    std::env::set_var("EGUARD_TRANSPORT", "http");
    std::env::set_var("EGUARD_AUTONOMOUS_RESPONSE", "true");
    std::env::set_var("EGUARD_RESPONSE_AUTO_ISOLATION_ENABLED", "true");
    std::env::set_var("EGUARD_RESPONSE_AUTO_ISOLATION_MIN_INCIDENTS", "5");
    let cfg = AgentConfig::load().expect("load config");

    assert_eq!(cfg.server_addr, "10.9.9.9:50052");
    assert_eq!(cfg.transport_mode, "http");
    assert!(cfg.response.autonomous_response);
    assert!(cfg.response.auto_isolation.enabled);
    assert_eq!(cfg.response.auto_isolation.min_incidents_in_window, 5);

    clear_env();
    let _ = std::fs::remove_file(path);
}

#[test]
// AC-CFG-004
fn env_server_addr_does_not_override_file_config_without_force() {
    let _guard = env_lock().lock().expect("env lock");
    clear_env();

    let path = std::env::temp_dir().join(format!(
        "eguard-agent-config-{}.toml",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default()
    ));

    let mut f = std::fs::File::create(&path).expect("create file");
    writeln!(f, "[agent]\nserver_addr=\"10.0.0.1:50052\"").expect("write file");

    std::env::set_var("EGUARD_AGENT_CONFIG", &path);
    std::env::set_var("EGUARD_SERVER_ADDR", "10.9.9.9:50052");

    let cfg = AgentConfig::load().expect("load config");
    assert_eq!(cfg.server_addr, "10.0.0.1:50052");

    clear_env();
    let _ = std::fs::remove_file(path);
}

#[test]
fn missing_agent_config_is_restored_from_last_known_good_copy() {
    let _guard = env_lock().lock().expect("env lock");
    clear_env();

    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let config_path =
        std::env::temp_dir().join(format!("eguard-agent-config-missing-{suffix}.toml"));
    let lkg_path = std::env::temp_dir().join(format!("eguard-agent-lkg-{suffix}.toml"));

    std::fs::write(
        &lkg_path,
        "[agent]\nserver_addr=\"203.0.113.10:50052\"\nenrollment_token=\"tok-lkg\"\nmode=\"active\"\n\n[transport]\nmode=\"grpc\"\n",
    )
    .expect("write lkg file");

    std::env::set_var("EGUARD_AGENT_CONFIG", &config_path);
    std::env::set_var("EGUARD_LAST_KNOWN_AGENT_CONFIG", &lkg_path);
    let cfg = AgentConfig::load().expect("load config from lkg");

    assert_eq!(cfg.server_addr, "203.0.113.10:50052");
    assert_eq!(cfg.enrollment_token.as_deref(), Some("tok-lkg"));
    assert!(
        config_path.exists(),
        "missing agent.conf should be restored"
    );

    clear_env();
    let _ = std::fs::remove_file(config_path);
    let _ = std::fs::remove_file(lkg_path);
}

#[test]
// AC-CFG-001 AC-CFG-002 AC-GRP-006
fn bootstrap_config_is_used_when_agent_config_missing() {
    let _guard = env_lock().lock().expect("env lock");
    clear_env();

    let path = std::env::temp_dir().join(format!(
        "eguard-bootstrap-config-{}.conf",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default()
    ));

    let mut f = std::fs::File::create(&path).expect("create bootstrap file");
    writeln!(
            f,
            "[server]\naddress = 10.11.12.13\ngrpc_port = 50052\nenrollment_token = abc123def456\ntenant_id = default"
        )
        .expect("write bootstrap file");

    std::env::set_var("EGUARD_BOOTSTRAP_CONFIG", &path);
    let cfg = AgentConfig::load().expect("load config");

    assert_eq!(cfg.server_addr, "10.11.12.13:50052");
    assert_eq!(cfg.transport_mode, "grpc");
    assert_eq!(cfg.enrollment_token.as_deref(), Some("abc123def456"));
    assert_eq!(cfg.tenant_id.as_deref(), Some("default"));
    assert_eq!(cfg.bootstrap_config_path.as_deref(), Some(path.as_path()));

    clear_env();
    let _ = std::fs::remove_file(path);
}

#[test]
// AC-CFG-001 AC-CFG-002 AC-GRP-006
fn bootstrap_config_overrides_existing_agent_config() {
    let _guard = env_lock().lock().expect("env lock");
    clear_env();

    let config_path = std::env::temp_dir().join(format!(
        "eguard-agent-config-{}.toml",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default()
    ));
    let bootstrap_path = std::env::temp_dir().join(format!(
        "eguard-bootstrap-config-{}.conf",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default()
    ));

    std::fs::write(&config_path, "[agent]\nserver_addr=\"10.9.9.9:50052\"\n")
        .expect("write config file");
    std::fs::write(
        &bootstrap_path,
        "[server]\naddress = 10.11.12.13\ngrpc_port = 50052\nenrollment_token = abc123def456\n",
    )
    .expect("write bootstrap file");

    std::env::set_var("EGUARD_AGENT_CONFIG", &config_path);
    std::env::set_var("EGUARD_BOOTSTRAP_CONFIG", &bootstrap_path);
    let cfg = AgentConfig::load().expect("load config");

    assert_eq!(cfg.server_addr, "10.11.12.13:50052");
    assert_eq!(cfg.enrollment_token.as_deref(), Some("abc123def456"));

    clear_env();
    let _ = std::fs::remove_file(config_path);
    let _ = std::fs::remove_file(bootstrap_path);
}

#[test]
fn legacy_json_bootstrap_is_rewritten_to_canonical_server_schema() {
    let _guard = env_lock().lock().expect("env lock");
    clear_env();

    let bootstrap_path = std::env::temp_dir().join(format!(
        "eguard-bootstrap-legacy-json-{}.conf",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default()
    ));

    std::fs::write(
        &bootstrap_path,
        r#"{
  "server_url": "https://rewrite.example:50052/install",
  "enrollment_token": "tok-rewrite-123",
  "tenant_id": "tenant-rw"
}"#,
    )
    .expect("write legacy bootstrap file");

    std::env::set_var("EGUARD_BOOTSTRAP_CONFIG", &bootstrap_path);
    let cfg = AgentConfig::load().expect("load config from legacy bootstrap");

    assert_eq!(cfg.server_addr, "rewrite.example:50052");
    assert_eq!(cfg.enrollment_token.as_deref(), Some("tok-rewrite-123"));

    let rewritten = std::fs::read_to_string(&bootstrap_path).expect("read rewritten bootstrap");
    assert!(rewritten.contains("[server]"));
    assert!(rewritten.contains("schema_version = 1"));
    assert!(rewritten.contains("migrated_from = legacy_json"));
    assert!(rewritten.contains("address = rewrite.example"));
    assert!(rewritten.contains("grpc_port = 50052"));

    clear_env();
    let _ = std::fs::remove_file(bootstrap_path);
}

#[test]
// AC-CFG-002
fn format_server_addr_handles_ipv6_without_port() {
    assert_eq!(
        format_server_addr("2001:db8::1", Some(50052)),
        "[2001:db8::1]:50052"
    );
    assert_eq!(
        format_server_addr("[2001:db8::1]:50052", Some(50051)),
        "[2001:db8::1]:50052"
    );
    assert_eq!(
        format_server_addr("eguard.example.com", Some(50052)),
        "eguard.example.com:50052"
    );
}

#[test]
// AC-CFG-010
fn parse_bool_accepts_expected_truthy_values() {
    assert!(parse_bool("1"));
    assert!(parse_bool("true"));
    assert!(parse_bool("YES"));
    assert!(parse_bool("enabled"));
    assert!(!parse_bool("0"));
    assert!(!parse_bool("false"));
}

#[test]
// AC-CFG-020
fn parse_cap_mb_handles_invalid_values() {
    assert_eq!(parse_cap_mb("10"), Some(10 * 1024 * 1024));
    assert_eq!(parse_cap_mb("not-a-number"), None);
}

#[test]
// AC-CFG-002
fn has_explicit_port_detects_ipv4_and_ipv6_forms() {
    assert!(has_explicit_port("127.0.0.1:50052"));
    assert!(has_explicit_port("[2001:db8::1]:50052"));
    assert!(!has_explicit_port("eguard.example.com"));
    assert!(!has_explicit_port("2001:db8::1"));
}

#[test]
// AC-CFG-001 AC-CFG-002
fn parse_bootstrap_config_ignores_comments_and_other_sections() {
    let cfg = parse_bootstrap_config(
        r#"
 [misc]
 address = ignored.example

 [server]
 address = 10.1.2.3 ; inline comment
 grpc_port = 50052 # inline comment
 enrollment_token = "tok-123"
 tenant_id = 'tenant-a'
 "#,
    )
    .expect("parse bootstrap");

    assert_eq!(cfg.address.as_deref(), Some("10.1.2.3"));
    assert_eq!(cfg.grpc_port, Some(50052));
    assert_eq!(cfg.enrollment_token.as_deref(), Some("tok-123"));
    assert_eq!(cfg.tenant_id.as_deref(), Some("tenant-a"));
}

#[test]
fn parse_bootstrap_config_supports_legacy_json_format() {
    let cfg = parse_bootstrap_config(
        r#"{
  "server_url": "https://bootstrap.example:50052/api/v1/agent-install/macos",
  "enrollment_token": "tok-json-123",
  "tenant_id": "tenant-json"
}"#,
    )
    .expect("parse legacy json bootstrap");

    assert_eq!(cfg.address.as_deref(), Some("bootstrap.example"));
    assert_eq!(cfg.grpc_port, Some(50052));
    assert_eq!(cfg.enrollment_token.as_deref(), Some("tok-json-123"));
    assert_eq!(cfg.tenant_id.as_deref(), Some("tenant-json"));
}

#[test]
fn parse_bootstrap_config_json_prefers_explicit_address() {
    let cfg = parse_bootstrap_config(
        r#"{
  "address": "10.55.66.77",
  "server_url": "https://ignored.example:8443/path",
  "grpc_port": 5443,
  "enrollment_token": "tok-json-addr"
}"#,
    )
    .expect("parse json bootstrap with explicit address");

    assert_eq!(cfg.address.as_deref(), Some("10.55.66.77"));
    assert_eq!(cfg.grpc_port, Some(5443));
    assert_eq!(cfg.enrollment_token.as_deref(), Some("tok-json-addr"));
}

#[test]
fn parse_bootstrap_config_rejects_unsupported_schema_version() {
    let err = parse_bootstrap_config(
        r#"[server]
schema_version = 99
address = 10.1.2.3
enrollment_token = tok-123
"#,
    )
    .expect_err("unsupported schema version must fail");

    assert!(err
        .to_string()
        .contains("unsupported bootstrap schema_version"));
}

#[test]
fn parse_bootstrap_config_rejects_missing_enrollment_token() {
    let err = parse_bootstrap_config(
        r#"[server]
schema_version = 1
address = 10.1.2.3
grpc_port = 50052
"#,
    )
    .expect_err("missing enrollment token must fail");

    assert!(err
        .to_string()
        .contains("bootstrap config missing enrollment_token"));
}

#[test]
fn parse_bootstrap_config_rejects_enrollment_token_control_chars() {
    let err = parse_bootstrap_config(
        "[server]\nschema_version = 1\naddress = 10.1.2.3\nenrollment_token = tok-123\rbad\n",
    )
    .expect_err("control chars in token must fail");

    assert!(err
        .to_string()
        .contains("bootstrap enrollment_token contains unsupported control characters"));
}

#[test]
// AC-CFG-004
fn resolve_config_path_fails_for_missing_explicit_env_path() {
    let _guard = env_lock().lock().expect("env lock");
    clear_env();
    std::env::set_var(
        "EGUARD_AGENT_CONFIG",
        "/tmp/eguard-agent-config-should-not-exist.toml",
    );

    let err = resolve_config_path().expect_err("missing explicit config path should fail");
    assert!(err.to_string().contains("does not exist"));
    clear_env();
}

#[test]
// AC-CFG-010 AC-CFG-011 AC-CFG-012 AC-CFG-013 AC-CFG-014
fn apply_response_policy_updates_only_provided_fields() {
    let mut dst = ResponsePolicy {
        kill: false,
        quarantine: false,
        capture_script: false,
    };
    let src = FileResponsePolicy {
        kill: Some(true),
        quarantine: None,
        capture_script: Some(true),
    };

    apply_response_policy(&mut dst, Some(src));
    assert!(dst.kill);
    assert!(!dst.quarantine);
    assert!(dst.capture_script);
}

#[test]
// AC-CFG-007 AC-CFG-008 AC-CFG-009 AC-CFG-010 AC-CFG-011 AC-CFG-012 AC-CFG-013 AC-CFG-014 AC-CFG-018 AC-CFG-019 AC-CFG-020 AC-CFG-021 AC-GRP-015 AC-GRP-027 AC-ENR-004 AC-EBP-045 AC-EBP-046
fn default_config_matches_expected_baseline_values() {
    let cfg = AgentConfig::default();
    assert!(matches!(cfg.mode, AgentMode::Learning));
    assert_eq!(cfg.transport_mode, "http");
    assert_eq!(cfg.offline_buffer_backend, "sqlite");
    assert_eq!(
        cfg.offline_buffer_path,
        "/var/lib/eguard-agent/offline-events.db"
    );
    assert_eq!(cfg.offline_buffer_cap_bytes, 100 * 1024 * 1024);
    assert_eq!(cfg.heartbeat_interval_secs, 30);
    assert_eq!(cfg.reconnect_backoff_max_secs, 300);
    assert!(cfg.telemetry_process_exec);
    assert!(cfg.telemetry_file_events);
    assert!(cfg.telemetry_network_connections);
    assert!(cfg.telemetry_dns_queries);
    assert!(cfg.telemetry_module_loads);
    assert!(cfg.telemetry_user_logins);
    assert_eq!(cfg.telemetry_flush_interval_ms, 100);
    assert_eq!(cfg.telemetry_max_batch_size, 100);
    assert_eq!(cfg.detection_max_file_scan_size_mb, 100);
    assert!(cfg.detection_scan_on_create);
    assert_eq!(cfg.compliance_check_interval_secs, 300);
    assert!(!cfg.compliance_auto_remediate);
    assert_eq!(cfg.policy_refresh_interval_secs, 300);
    assert_eq!(cfg.baseline_learning_period_days, 7);
    assert_eq!(cfg.baseline_refresh_interval_days, 7);
    assert_eq!(cfg.baseline_stale_after_days, 30);
    assert_eq!(cfg.self_protection_integrity_check_interval_secs, 60);
    assert!(cfg.self_protection_prevent_uninstall);
    assert!(cfg.tls_pinned_ca_sha256.is_none());
    assert!(cfg.tls_ca_pin_path.is_none());
    assert_eq!(cfg.tls_rotate_before_expiry_days, 30);
    assert!(!cfg.response.autonomous_response);
    assert!(!cfg.response.dry_run);
}

#[test]
// AC-CFG-005 AC-CFG-006 AC-CFG-007 AC-CFG-008 AC-CFG-009 AC-CFG-018 AC-CFG-019 AC-CFG-021 AC-GRP-097 AC-EBP-045 AC-EBP-046
fn file_config_loads_extended_sections() {
    let _guard = env_lock().lock().expect("env lock");
    clear_env();

    let path = std::env::temp_dir().join(format!(
        "eguard-agent-config-extended-{}.toml",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default()
    ));

    let mut f = std::fs::File::create(&path).expect("create file");
    writeln!(
        f,
        "[agent]\nid=\"agent-123\"\nmachine_id=\"machine-xyz\"\n\
         [server]\naddress=\"10.20.30.40\"\ngrpc_port=50052\ncert_file=\"/tmp/agent.crt\"\nkey_file=\"/tmp/agent.key\"\nca_file=\"/tmp/ca.crt\"\n\
         [tls]\npinned_ca_sha256=\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\nca_pin_path=\"/tmp/ca.pin.sha256\"\nrotate_before_expiry_days=45\n\
         [heartbeat]\ninterval_secs=45\nreconnect_backoff_max_secs=120\n\
         [telemetry]\nprocess_exec=true\nfile_events=false\nnetwork_connections=true\ndns_queries=false\nmodule_loads=true\nuser_logins=false\nflush_interval_ms=250\nmax_batch_size=64\n\
         [detection]\nsigma_rules_dir=\"/opt/rules/sigma\"\nyara_rules_dir=\"/opt/rules/yara\"\nioc_dir=\"/opt/rules/ioc\"\nscan_on_create=false\nmax_file_scan_size_mb=42\n\
         [compliance]\ncheck_interval_secs=900\nauto_remediate=true\n\
         [control_plane]\npolicy_refresh_interval_secs=45\n\
         [baseline]\nlearning_period_days=10\nrefresh_interval_days=14\nstale_after_days=40\n\
         [self_protection]\nintegrity_check_interval_secs=90\nprevent_uninstall=false"
    )
    .expect("write file");

    std::env::set_var("EGUARD_AGENT_CONFIG", &path);
    let cfg = AgentConfig::load().expect("load config");

    assert_eq!(cfg.agent_id, "agent-123");
    assert_eq!(cfg.machine_id.as_deref(), Some("machine-xyz"));
    assert_eq!(cfg.server_addr, "10.20.30.40:50052");
    assert_eq!(cfg.tls_cert_path.as_deref(), Some("/tmp/agent.crt"));
    assert_eq!(cfg.tls_key_path.as_deref(), Some("/tmp/agent.key"));
    assert_eq!(cfg.tls_ca_path.as_deref(), Some("/tmp/ca.crt"));
    assert_eq!(
        cfg.tls_pinned_ca_sha256.as_deref(),
        Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    );
    assert_eq!(cfg.tls_ca_pin_path.as_deref(), Some("/tmp/ca.pin.sha256"));
    assert_eq!(cfg.tls_rotate_before_expiry_days, 45);
    assert_eq!(cfg.heartbeat_interval_secs, 45);
    assert_eq!(cfg.reconnect_backoff_max_secs, 120);
    assert!(cfg.telemetry_process_exec);
    assert!(!cfg.telemetry_file_events);
    assert!(cfg.telemetry_network_connections);
    assert!(!cfg.telemetry_dns_queries);
    assert!(cfg.telemetry_module_loads);
    assert!(!cfg.telemetry_user_logins);
    assert_eq!(cfg.telemetry_flush_interval_ms, 250);
    assert_eq!(cfg.telemetry_max_batch_size, 64);
    assert_eq!(cfg.detection_sigma_rules_dir, "/opt/rules/sigma");
    assert_eq!(cfg.detection_yara_rules_dir, "/opt/rules/yara");
    assert_eq!(cfg.detection_ioc_dir, "/opt/rules/ioc");
    assert!(!cfg.detection_scan_on_create);
    assert_eq!(cfg.detection_max_file_scan_size_mb, 42);
    assert_eq!(cfg.compliance_check_interval_secs, 900);
    assert!(cfg.compliance_auto_remediate);
    assert_eq!(cfg.policy_refresh_interval_secs, 45);
    assert_eq!(cfg.baseline_learning_period_days, 10);
    assert_eq!(cfg.baseline_refresh_interval_days, 14);
    assert_eq!(cfg.baseline_stale_after_days, 40);
    assert_eq!(cfg.self_protection_integrity_check_interval_secs, 90);
    assert!(!cfg.self_protection_prevent_uninstall);

    clear_env();
    let _ = std::fs::remove_file(path);
}

#[test]
// AC-CFG-004
fn eguard_server_fallback_env_is_used_when_primary_is_absent() {
    let _guard = env_lock().lock().expect("env lock");
    clear_env();
    std::env::set_var("EGUARD_SERVER", "10.2.3.4:50052");

    let mut cfg = AgentConfig::default();
    cfg.apply_env_overrides();
    assert_eq!(cfg.server_addr, "10.2.3.4:50052");

    clear_env();
}

#[test]
fn dlp_environment_overrides_are_loaded() {
    let _guard = env_lock().lock().expect("env lock");
    clear_env();
    std::env::set_var("EGUARD_DLP_ENABLED", "true");
    std::env::set_var("EGUARD_DLP_RULES_PATH", "/opt/eguard/dlp.json");
    std::env::set_var("EGUARD_DLP_MAX_FILE_SCAN_SIZE_MB", "25");

    let mut cfg = AgentConfig::default();
    cfg.apply_env_overrides();
    assert!(cfg.dlp_enabled);
    assert_eq!(cfg.dlp_rules_path, "/opt/eguard/dlp.json");
    assert_eq!(cfg.dlp_max_file_scan_size_mb, 25);

    clear_env();
}

#[test]
// AC-CFG-004
fn eguard_server_addr_takes_precedence_over_eguard_server() {
    let _guard = env_lock().lock().expect("env lock");
    clear_env();
    std::env::set_var("EGUARD_SERVER", "10.2.3.4:50052");
    std::env::set_var("EGUARD_SERVER_ADDR", "10.9.9.9:50052");

    let mut cfg = AgentConfig::default();
    cfg.apply_env_overrides();
    assert_eq!(cfg.server_addr, "10.9.9.9:50052");

    clear_env();
}

#[test]
// AC-CFG-004
fn eguard_server_addr_does_not_override_bootstrap_by_default() {
    let _guard = env_lock().lock().expect("env lock");
    clear_env();
    std::env::set_var("EGUARD_SERVER_ADDR", "10.9.9.9:50052");

    let mut cfg = AgentConfig::default();
    cfg.server_addr = "10.11.12.13:50053".to_string();
    cfg.bootstrap_config_path = Some(std::path::PathBuf::from("/tmp/bootstrap.conf"));
    cfg.apply_env_overrides();

    assert_eq!(cfg.server_addr, "10.11.12.13:50053");

    clear_env();
}

#[test]
// AC-CFG-004
fn eguard_server_addr_force_override_applies_even_with_bootstrap() {
    let _guard = env_lock().lock().expect("env lock");
    clear_env();
    std::env::set_var("EGUARD_SERVER_ADDR", "10.9.9.9:50052");
    std::env::set_var("EGUARD_SERVER_ADDR_FORCE", "true");

    let mut cfg = AgentConfig::default();
    cfg.server_addr = "10.11.12.13:50053".to_string();
    cfg.bootstrap_config_path = Some(std::path::PathBuf::from("/tmp/bootstrap.conf"));
    cfg.apply_env_overrides();

    assert_eq!(cfg.server_addr, "10.9.9.9:50052");

    clear_env();
}

#[test]
// AC-CFG-004
fn policy_refresh_interval_env_override_is_applied() {
    let _guard = env_lock().lock().expect("env lock");
    clear_env();
    std::env::set_var("EGUARD_POLICY_REFRESH_INTERVAL_SECS", "75");

    let mut cfg = AgentConfig::default();
    cfg.apply_env_overrides();

    assert_eq!(cfg.policy_refresh_interval_secs, 75);

    clear_env();
}

#[test]
// AC-ATP-082 AC-ATP-085
fn tls_policy_env_overrides_are_applied() {
    let _guard = env_lock().lock().expect("env lock");
    clear_env();
    std::env::set_var(
        "EGUARD_TLS_PINNED_CA_SHA256",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    );
    std::env::set_var("EGUARD_TLS_CA_PIN_PATH", "/tmp/eguard-ca.pin.sha256");
    std::env::set_var("EGUARD_TLS_ROTATE_BEFORE_DAYS", "12");

    let mut cfg = AgentConfig::default();
    cfg.apply_env_overrides();

    assert_eq!(
        cfg.tls_pinned_ca_sha256.as_deref(),
        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    );
    assert_eq!(
        cfg.tls_ca_pin_path.as_deref(),
        Some("/tmp/eguard-ca.pin.sha256")
    );
    assert_eq!(cfg.tls_rotate_before_expiry_days, 12);

    clear_env();
}

#[test]
// AC-CFG-001
fn resolve_bootstrap_path_fails_for_missing_explicit_env_path() {
    let _guard = env_lock().lock().expect("env lock");
    clear_env();
    std::env::set_var(
        "EGUARD_BOOTSTRAP_CONFIG",
        "/tmp/eguard-bootstrap-config-should-not-exist.conf",
    );

    let err = resolve_bootstrap_path().expect_err("missing explicit bootstrap path should fail");
    assert!(err.to_string().contains("does not exist"));

    clear_env();
}

#[test]
// AC-CFG-003 AC-ENR-003
fn remove_bootstrap_config_deletes_existing_file() {
    let path = std::env::temp_dir().join(format!(
        "eguard-bootstrap-remove-{}.conf",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default()
    ));
    std::fs::write(&path, "test=true\n").expect("write bootstrap");
    assert!(path.exists());

    remove_bootstrap_config(&path).expect("remove bootstrap");
    assert!(!path.exists());
}

#[test]
// AC-CFG-022
fn expected_config_files_match_documented_layout() {
    let expected = expected_config_files();
    assert!(expected.contains(&"/etc/eguard-agent/bootstrap.conf"));
    assert!(expected.contains(&"/etc/eguard-agent/agent.conf"));
    assert!(expected.contains(&"/etc/eguard-agent/certs/agent.crt"));
    assert!(expected.contains(&"/etc/eguard-agent/certs/agent.key"));
    assert!(expected.contains(&"/etc/eguard-agent/certs/ca.crt"));
}

#[test]
// AC-CFG-023
fn expected_data_paths_match_documented_layout() {
    let expected = expected_data_paths();
    assert!(expected.contains(&"/var/lib/eguard-agent/buffer.db"));
    assert!(expected.contains(&"/var/lib/eguard-agent/baselines.bin"));
    assert!(expected.contains(&"/var/lib/eguard-agent/rules/sigma/"));
    assert!(expected.contains(&"/var/lib/eguard-agent/rules/yara/"));
    assert!(expected.contains(&"/var/lib/eguard-agent/rules/ioc/"));
    assert!(expected.contains(&"/var/lib/eguard-agent/quarantine/"));
    assert!(expected.contains(&"/var/lib/eguard-agent/rules-staging/"));
}

#[test]
fn ztna_controller_url_always_targets_the_agent_listener() {
    let _guard = env_lock().lock().expect("env lock");
    clear_env();
    assert_eq!(
        AgentConfig::default().ztna_controller_base_url,
        "http://127.0.0.1:50053"
    );

    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("agent.conf");
    std::fs::write(
        &path,
        "[ztna]\ncontroller_base_url = \"http://10.0.0.5:50054\"\n",
    )
    .expect("write config");
    std::env::set_var("EGUARD_AGENT_CONFIG", &path);
    let from_file = AgentConfig::load().expect("load file config");
    assert_eq!(from_file.ztna_controller_base_url, "http://10.0.0.5:50053");

    std::env::set_var(
        "EGUARD_ZTNA_CONTROLLER_BASE_URL",
        "https://edr.example:50054/",
    );
    let from_env = AgentConfig::load().expect("load env config");
    assert_eq!(
        from_env.ztna_controller_base_url,
        "https://edr.example:50053"
    );
    clear_env();
}
