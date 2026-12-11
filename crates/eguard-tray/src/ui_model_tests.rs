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
