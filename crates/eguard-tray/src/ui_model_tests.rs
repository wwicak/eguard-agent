use super::*;
use crate::state::{CustomClient, RecentLaunchEntry, TrayPreferences};

fn bookmark(app_id: &str, app_type: &str, host: &str) -> BookmarkEntry {
    serde_json::from_value(serde_json::json!({
        "app_id": app_id,
        "name": app_id.to_uppercase(),
        "app_type": app_type,
        "launch_uri": format!("eguard-ztna://launch?app_id={app_id}"),
        "target_host": host,
    }))
    .unwrap()
}

fn recent(app_id: &str, at: i64) -> RecentLaunchEntry {
    RecentLaunchEntry {
        app_id: app_id.into(),
        app_name: String::new(),
        target: String::new(),
        launcher: None,
        app_type: "ssh".into(),
        pam: false,
        launched_at_unix: at,
    }
}

fn ids(apps: &[UiApp]) -> Vec<&str> {
    apps.iter().map(|a| a.bookmark.app_id.as_str()).collect()
}

#[test]
fn ordering_is_favorites_then_recent_then_server_order() {
    let mut prefs = TrayPreferences::default();
    prefs.favorite_app_ids = vec!["e".into(), "c".into()];
    prefs.recent_launches = vec![recent("d", 20), recent("c", 15), recent("b", 10)];
    let bookmarks = ["a", "b", "c", "d", "e", "f"]
        .iter()
        .map(|id| bookmark(id, "ssh", "h"))
        .collect();
    let apps = build_ui_apps(bookmarks, &[], &prefs, |_| None);
    assert_eq!(ids(&apps), ["e", "c", "d", "b", "a", "f"]);
    assert!(apps[0].favorite && !apps[2].favorite);
    assert_eq!(apps[2].last_launched_at_unix, Some(20));
    assert_eq!(apps[4].last_launched_at_unix, None);
}

#[test]
fn deny_marking_and_credentials_from_extras() {
    let extras: BookmarkExtrasFile = serde_json::from_str(
        r#"{"bookmarks":[
            {"app_id":"a","policy_decision":"DENY","policy_reason":"Outside hours",
             "credentials":[{"id":7,"label":"root","username":"root","credential_type":"password"},
                            {"id":9,"label":"ops","username":"ops"}],
             "credential_id":9},
            {"app_id":"b","policy_decision":"allow"}
        ]}"#,
    )
    .unwrap();
    let apps = build_ui_apps(
        vec![
            bookmark("a", "ssh", "h"),
            bookmark("b", "rdp", "h"),
            bookmark("c", "web", "h"),
        ],
        &extras.bookmarks,
        &TrayPreferences::default(),
        |_| None,
    );
    assert!(apps[0].denied);
    assert_eq!(apps[0].policy_reason.as_deref(), Some("Outside hours"));
    assert_eq!(apps[0].credentials.len(), 2);
    assert_eq!(apps[0].default_credential_id, Some(9));
    assert!(!apps[1].denied && !apps[2].denied);
    assert_eq!(apps[1].protocol, "rdp");
    assert_eq!(apps[2].protocol, "web");
    assert_eq!(apps[2].launcher, "system");
}

#[test]
fn ui_app_serializes_flat_for_existing_js() {
    let apps = build_ui_apps(
        vec![bookmark("a", "ssh", "h")],
        &[],
        &TrayPreferences::default(),
        |_| None,
    );
    let json = serde_json::to_value(&apps[0]).unwrap();
    assert_eq!(json["app_id"], "a");
    assert_eq!(json["target_host"], "h");
    assert_eq!(json["launcher"], "auto");
    assert_eq!(json["denied"], false);
    assert_eq!(json["server_session"], false);
}

#[test]
fn tray_counts_open_applications_without_claiming_a_connection() {
    assert_eq!(open_applications_label(0), "No applications open");
    assert_eq!(open_applications_label(1), "1 application open");
    assert_eq!(open_applications_label(3), "3 applications open");
}

#[test]
fn server_sessions_are_marked_whatever_the_local_client_is() {
    let mut app = bookmark("a", "rdp", "h");
    app.launch_uri =
        "eguard-ztna://launch?app_id=a&type=rdp&target=h&launcher=bastion_rdp".to_string();
    let mut prefs = TrayPreferences::default();
    remember_app_choice(&mut prefs, "a", "mstsc", None);
    let apps = build_ui_apps(vec![app], &[], &prefs, |_| None);
    assert!(apps[0].server_session);
}

#[test]
fn credential_fallback_to_single_legacy_id() {
    let (opts, default) = credential_options(None, Some(5), Some("alice"));
    assert_eq!(default, Some(5));
    assert_eq!(opts.len(), 1);
    assert_eq!(opts[0].id, 5);
    assert_eq!(opts[0].username, "alice");
    let (opts, default) = credential_options(None, None, None);
    assert!(opts.is_empty() && default.is_none());
}

#[test]
fn launcher_value_reflects_per_app_override() {
    let mut prefs = TrayPreferences::default();
    prefs.clients.ssh.custom.push(CustomClient {
        id: "termius".into(),
        name: "Termius".into(),
        path: "Termius.exe".into(),
        args: "ssh://{user}@{host}:{port}".into(),
    });
    remember_app_choice(&mut prefs, "a", "custom:termius", None);
    let apps = build_ui_apps(vec![bookmark("a", "ssh", "h")], &[], &prefs, |_| None);
    assert_eq!(apps[0].launcher, "custom:termius");
    remember_app_choice(&mut prefs, "a", "default", None);
    assert!(!prefs.per_app.contains_key("a"));
    remember_app_choice(&mut prefs, "a", "default", Some(3));
    assert_eq!(prefs.per_app["a"].credential_id, Some(3));
    assert_eq!(prefs.per_app["a"].launcher, None);
}

#[test]
fn set_favorite_is_idempotent() {
    let mut prefs = TrayPreferences::default();
    set_favorite(&mut prefs, "x", true);
    set_favorite(&mut prefs, "x", true);
    assert_eq!(prefs.favorite_app_ids, ["x"]);
    set_favorite(&mut prefs, "x", false);
    set_favorite(&mut prefs, "x", false);
    assert!(prefs.favorite_app_ids.is_empty());
}

#[test]
fn launcher_override_keeps_bastion() {
    assert_eq!(
        effective_launcher_override(None, "putty").as_deref(),
        Some("putty")
    );
    assert_eq!(
        effective_launcher_override(Some("putty"), "default").as_deref(),
        Some("putty")
    );
    assert_eq!(effective_launcher_override(None, "default"), None);
    assert_eq!(
        effective_launcher_override(Some("bastion_ssh"), "openssh").as_deref(),
        Some("bastion_ssh")
    );
    assert_eq!(
        effective_launcher_override(Some("bastion"), "html5").as_deref(),
        Some("bastion_web")
    );
}

#[test]
fn validate_preferences_rejects_bad_custom_clients() {
    let mut prefs = TrayPreferences::default();
    assert!(validate_preferences(&prefs).is_ok());
    prefs.clients.ssh.custom.push(CustomClient {
        id: "t".into(),
        name: "T".into(),
        path: "t.exe".into(),
        args: "{host} {bogus}".into(),
    });
    assert!(validate_preferences(&prefs).is_err());
    prefs.clients.ssh.custom[0].args = "{user}@{host} -p {port}".into();
    assert!(validate_preferences(&prefs).is_ok());
    prefs.clients.ssh.default = "custom:missing".into();
    assert!(validate_preferences(&prefs).is_err());
    prefs.clients.ssh.default = "custom:t".into();
    assert!(validate_preferences(&prefs).is_ok());
    prefs
        .clients
        .ssh
        .custom
        .push(prefs.clients.ssh.custom[0].clone());
    assert!(validate_preferences(&prefs)
        .unwrap_err()
        .to_string()
        .contains("duplicate"));
    prefs.clients.ssh.custom.pop();
    prefs.clients.rdp.default = "putty".into();
    assert!(validate_preferences(&prefs).is_err());
    prefs.clients.rdp.default = "auto".into();
    prefs.general.log_level = "verbose".into();
    assert!(validate_preferences(&prefs).is_err());
}

#[test]
fn validate_preferences_checks_builtin_client_paths() {
    let mut prefs = TrayPreferences::default();
    prefs
        .clients
        .ssh
        .paths
        .insert("putty".into(), r"D:\Tools\putty.exe".into());
    prefs
        .clients
        .vnc
        .paths
        .insert("vncviewer".into(), r"C:\VNC\vncviewer.exe".into());
    assert!(validate_preferences(&prefs).is_ok());
    prefs
        .clients
        .ssh
        .paths
        .insert("putty".into(), "  \"\" ".into());
    assert!(validate_preferences(&prefs)
        .unwrap_err()
        .to_string()
        .contains("empty"));
    prefs.clients.ssh.paths.clear();
    prefs
        .clients
        .rdp
        .paths
        .insert("putty".into(), r"C:\putty.exe".into());
    assert!(validate_preferences(&prefs)
        .unwrap_err()
        .to_string()
        .contains("not a built-in"));
}

#[test]
fn vnc_has_vncviewer_builtin() {
    assert_eq!(builtin_launchers("vnc"), ["vncviewer"]);
    let mut prefs = TrayPreferences::default();
    prefs.clients.vnc.default = "vncviewer".into();
    assert!(validate_preferences(&prefs).is_ok());
}

#[test]
fn server_endpoint_parsing() {
    assert_eq!(
        parse_server_endpoint("10.0.0.1:50052"),
        Some(("10.0.0.1".into(), 50052))
    );
    assert_eq!(
        parse_server_endpoint("https://ctl.example.com/api"),
        Some(("ctl.example.com".into(), 443))
    );
    assert_eq!(
        parse_server_endpoint("http://ctl:8080"),
        Some(("ctl".into(), 8080))
    );
    assert_eq!(
        parse_server_endpoint("[fd00::1]:9000"),
        Some(("fd00::1".into(), 9000))
    );
    assert_eq!(
        parse_server_endpoint("fd00::1"),
        Some(("fd00::1".into(), 443))
    );
    assert_eq!(
        parse_server_endpoint("ctl.example.com"),
        Some(("ctl.example.com".into(), 443))
    );
    assert_eq!(parse_server_endpoint(""), None);
    assert_eq!(parse_server_endpoint("host:notaport"), None);
}

#[test]
fn wg_handshake_parsing() {
    let out = "eguard0\tPUBKEY1=\t1000\neguard0\tPUBKEY2=\t0\ngarbage\n";
    let parsed = parse_wg_handshakes(out, 1100);
    assert_eq!(
        parsed,
        vec![("eguard0".into(), Some(100)), ("eguard0".into(), None)]
    );
    assert!(gateway_handshake_ok(&parsed));
    assert!(!gateway_handshake_ok(&parse_wg_handshakes(
        "wg\tK\t1000\n",
        2000
    )));
}

#[test]
fn dns_targets_skip_ips_and_duplicates() {
    let bms = vec![
        bookmark("a", "ssh", "srv.corp"),
        bookmark("b", "ssh", "SRV.corp"),
        bookmark("c", "ssh", "10.0.0.5"),
        bookmark("d", "ssh", "db.corp"),
        bookmark("e", "ssh", "x.corp"),
    ];
    assert_eq!(dns_targets(&bms, 2), ["srv.corp", "db.corp"]);
}

#[test]
fn launch_errors_become_plain_sentences_and_keep_the_raw_text() {
    // (real error text, expected title fragment, fix is in Settings)
    let cases = [
        ("This device is not registered for ZTNA access yet. Reinstall eGuard with a new installer from the admin portal.", "not registered", false),
        ("The server did not accept this device's ZTNA registration. Reinstall eGuard with a new installer from the admin portal.", "no longer accepts", false),
        ("pam checkout denied: outside_hours", "not allowed", false),
        ("Request denied", "not approved", false),
        ("Request expired", "expired", false),
        ("Request revoked", "ended without access", false),
        ("PuTTY cannot use the supplied PEM private key. Choose OpenSSH in Settings > Clients > SSH.", "cannot use the key", true),
        ("PuTTY client `putty.exe` not found. Install PuTTY or change Settings > Clients > SSH.", "PuTTY is not installed", true),
        ("OpenSSH client `ssh.exe` not found in PATH. Install OpenSSH or change Settings > Clients > SSH.", "OpenSSH is not installed", true),
        ("Remote Desktop (mstsc.exe) is not available. Install it or change Settings > Clients > RDP.", "Remote Desktop was not found", true),
        ("No VNC viewer found (`vncviewer.exe`/`tvnviewer.exe`). Install one or set its path in Settings > Clients > VNC.", "No VNC viewer", true),
        ("PuTTY not found at `C:\\x.exe`. Fix the path in Settings > Clients > SSH.", "was not found", true),
        ("Custom client executable not found. Check its path in Settings > Clients.", "was not found", true),
        ("launch rdp client: Access is denied. (os error 5)", "did not start", true),
        ("open browser for https://a.corp: ShellExecuteW=2", "browser did not open", false),
        ("browser terminal requires credential_id", "needs a saved account", false),
        ("resolve server base url for bastion session", "which eGuard server", false),
        ("RDP bastion broker is not available for this session (check that a PAM credential is linked to the application)", "could not prepare", false),
        ("browser terminal session request failed: status=503 Service Unavailable", "had a problem", false),
        ("browser terminal session request failed: status=403 Forbidden", "refused", false),
        ("send ztna request_tunnel: error sending request", "could not reach", false),
        ("decode browser terminal session response: expected value", "cannot read", false),
        ("unsupported launch target `ftp`", "cannot open", false),
    ];
    for (raw, title, settings) in cases {
        let failure = describe_launch_failure("app", raw);
        assert!(failure.title.contains(title), "{raw} -> {}", failure.title);
        assert_eq!(failure.open_settings, settings, "{raw}");
        assert_eq!(failure.detail, raw);
        assert!(!failure.next_step.is_empty());
    }
}

#[test]
fn unknown_launch_error_gets_no_invented_cause() {
    let failure = describe_launch_failure("app", "something new");
    assert_eq!(failure.title, "The application did not open.");
    assert!(failure.next_step.contains("technical details"));
    assert!(!failure.open_settings);
}

#[test]
fn agent_status_never_claims_a_server_connection() {
    assert_eq!(agent_status("RUNNING", Some(3)).1, "Agent running");
    assert_eq!(agent_status("RUNNING", None).0, "running");
    assert_eq!(
        agent_status("RUNNING", Some(480)),
        ("stale", "Agent running, data is 8 min old".to_string())
    );
    assert_eq!(agent_status("STOPPED", Some(3)).0, "stopped");
    assert_eq!(agent_status("START_PENDING", None).0, "starting");
    assert_eq!(agent_status("Unknown", None).0, "unknown");
    for service in ["RUNNING", "STOPPED", "START_PENDING", "Unknown"] {
        let label = agent_status(service, Some(900)).1.to_ascii_lowercase();
        assert!(!label.contains("connected") && !label.contains("server"));
    }
}

fn option<'a>(all: &'a [ProtocolResolution], proto: &str, launcher: &str) -> &'a ClientResolution {
    all.iter()
        .find(|p| p.proto == proto)
        .and_then(|p| p.options.iter().find(|o| o.launcher == launcher))
        .unwrap()
}

#[test]
fn auto_client_follows_the_launch_order() {
    let prefs = TrayPreferences::default();
    let mut installed = LaunchClients {
        putty: Some("C:\\putty.exe".into()),
        openssh: Some("C:\\ssh.exe".into()),
        ..Default::default()
    };
    let all = resolve_clients(&prefs, &installed, |_| true, |_| true);
    assert_eq!(option(&all, "ssh", "auto").client, "putty");
    assert_eq!(option(&all, "web", "auto").client, "system");
    assert!(option(&all, "web", "auto").found);
    // Nothing detected: say so instead of naming a client that cannot start.
    assert!(!option(&all, "vnc", "auto").found);
    assert!(!option(&all, "rdp", "auto").found);

    installed.putty = None;
    let all = resolve_clients(&prefs, &installed, |_| true, |_| true);
    assert_eq!(option(&all, "ssh", "auto").client, "openssh");
    assert_eq!(
        option(&all, "ssh", "auto").path.as_deref(),
        Some("C:\\ssh.exe")
    );
}

#[test]
fn configured_and_custom_clients_do_not_fall_back() {
    let mut prefs = TrayPreferences::default();
    prefs
        .clients
        .rdp
        .paths
        .insert("mstsc".into(), "D:\\gone.exe".into());
    prefs.clients.vnc.custom.push(CustomClient {
        id: "mine".into(),
        name: "Mine".into(),
        path: "D:\\mine.exe".into(),
        args: "{host}".into(),
    });
    prefs.clients.vnc.default = "custom:mine".into();
    prefs.clients.ssh.default = "custom:deleted".into();
    let installed = LaunchClients {
        mstsc: Some("C:\\mstsc.exe".into()),
        ..Default::default()
    };
    let all = resolve_clients(&prefs, &installed, |_| false, |_| true);
    let rdp = option(&all, "rdp", "auto");
    assert_eq!(rdp.path.as_deref(), Some("D:\\gone.exe"));
    assert!(!rdp.found);
    assert!(option(&all, "vnc", "custom:mine").found);
    let saved = |proto: &str| {
        all.iter()
            .find(|p| p.proto == proto)
            .unwrap()
            .launcher
            .clone()
    };
    assert_eq!(saved("vnc"), "custom:mine");
    assert_eq!(saved("ssh"), "auto");
}
