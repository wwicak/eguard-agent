use super::*;
use crate::state::TrayPreferences;

#[test]
fn migrate_v1_preserves_existing_state() {
    let prefs: TrayPreferences = serde_json::from_str(
        r#"{
        "favorite_app_ids":["lab"],
        "recent_launches":[{"app_id":"lab","launched_at_unix":42}],
        "acknowledged_dlp_detection_unix":123
    }"#,
    )
    .unwrap();
    assert_eq!(prefs.version, 2);
    assert_eq!(prefs.favorite_app_ids, ["lab"]);
    assert_eq!(prefs.recent_launches[0].launched_at_unix, 42);
    assert_eq!(prefs.acknowledged_dlp_detection_unix, Some(123));
    assert_eq!(prefs.clients.ssh.default, "auto");
    assert_eq!(prefs.clients.web.default, "system");
    assert!(prefs.general.autostart && prefs.general.toast);
    assert!(!prefs.general.open_manager_on_start);
    assert_eq!(prefs.general.log_level, "info");
}

fn custom() -> CustomClient {
    CustomClient {
        id: "term".into(),
        name: "Terminal".into(),
        path: r"C:\Apps\term.exe".into(),
        args: "{host}".into(),
    }
}

#[test]
fn round_trip_v2_and_partial_defaults() {
    let mut prefs: TrayPreferences = serde_json::from_str(
        r#"{"clients":{"ssh":{"default":"openssh"}},"general":{"toast":false}}"#,
    )
    .unwrap();
    assert!(prefs.general.autostart);
    assert!(!prefs.general.toast);
    assert_eq!(prefs.clients.rdp.default, "auto");
    assert_eq!(prefs.clients.web.default, "system");
    prefs.clients.ssh.custom.push(custom());
    prefs.per_app.insert(
        "lab".into(),
        AppPreferences {
            launcher: Some("custom:term".into()),
            credential_id: Some(1),
        },
    );
    let json = serde_json::to_value(&prefs).unwrap();
    let copy: TrayPreferences = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(json, serde_json::to_value(copy).unwrap());
    assert_eq!(json["version"], 2);
    assert_eq!(json["per_app"]["lab"]["credential_id"], 1);
}

#[test]
fn saves_atomically_and_replaces_existing_v1() {
    let dir = std::env::temp_dir().join(format!(
        "eguard-prefs-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("prefs.json");
    std::fs::write(&path, r#"{"favorite_app_ids":["old"]}"#).unwrap();
    let prefs = TrayPreferences {
        version: 1,
        favorite_app_ids: vec!["new".into()],
        ..Default::default()
    };
    save_preferences(&path, &prefs).unwrap();
    let copy: TrayPreferences = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(copy.version, 2);
    assert_eq!(copy.favorite_app_ids, ["new"]);
    save_preferences(&path, &copy).unwrap();
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    std::fs::remove_dir_all(dir).unwrap();
}

fn context() -> ArgContext {
    ArgContext {
        host: Some("127.0.0.1".into()),
        port: Some(2222),
        user: Some("Test User".into()),
        url: Some("https://example.test/a b".into()),
        app_id: "lab".into(),
        session_id: "s1".into(),
        password_file: Some(r"C:\Temp Files\once.txt".into()),
    }
}

#[test]
fn render_argument_cases() {
    let cases: &[(&str, &[&str])] = &[
        ("", &[]),
        (
            "  ssh\t-p {port}  {host} ",
            &["ssh", "-p", "2222", "127.0.0.1"],
        ),
        (r#"-l "{user}" {host}"#, &["-l", "Test User", "127.0.0.1"]),
        (
            "ssh://{user}@{host}:{port}",
            &["ssh://Test User@127.0.0.1:2222"],
        ),
        ("--app={url}", &["--app=https://example.test/a b"]),
        (
            r#""C:\Program Files\App" --file={password_file}"#,
            &[r"C:\Program Files\App", r"--file=C:\Temp Files\once.txt"],
        ),
        ("{app_id}:{session_id}", &["lab:s1"]),
        (r#"a" b "c """#, &["a b c", ""]),
        (r#""say \"hello\"""#, &["say \"hello\""]),
        ("{user}{user}", &["Test UserTest User"]),
    ];
    for (template, expected) in cases {
        assert_eq!(
            render_args(template, &context()).unwrap(),
            *expected,
            "{template}"
        );
    }
}

#[test]
fn render_missing_and_unknown_values_fail_without_leaking_values() {
    let ctx = ArgContext::default();
    assert_eq!(
        render_args("{user} {password_file}", &ctx).unwrap(),
        ["", ""]
    );
    for template in [
        "{host}",
        "{url}",
        "{port}",
        "{app_id}",
        "{session_id}",
        "{password}",
        "{wat}",
        "{host",
        "oops}",
        "\"unterminated",
    ] {
        assert!(render_args(template, &ctx).is_err(), "{template}");
    }
    let ctx = ArgContext {
        host: Some(String::new()),
        url: Some(String::new()),
        ..Default::default()
    };
    assert!(render_args("{host}", &ctx).is_err());
    assert!(render_args("{url}", &ctx).is_err());
}

#[test]
fn context_cannot_inject_argv_or_placeholders() {
    let ctx = ArgContext {
        user: Some("x\" --password {secret}".into()),
        ..context()
    };
    assert_eq!(
        render_args("--user={user}", &ctx).unwrap(),
        ["--user=x\" --password {secret}"]
    );
}

#[test]
fn launcher_resolution_precedence() {
    let mut prefs = TrayPreferences::default();
    assert_eq!(resolve_launcher(&prefs, "ssh", "lab"), LauncherChoice::Auto);
    prefs.clients.ssh.default = "openssh".into();
    assert_eq!(
        resolve_launcher(&prefs, "ssh", "lab"),
        LauncherChoice::BuiltIn("openssh")
    );
    prefs.per_app.insert(
        "lab".into(),
        AppPreferences {
            launcher: Some("putty".into()),
            ..Default::default()
        },
    );
    assert_eq!(
        resolve_launcher(&prefs, "ssh", "lab"),
        LauncherChoice::BuiltIn("putty")
    );
    prefs.per_app.get_mut("lab").unwrap().launcher = Some("auto".into());
    assert_eq!(resolve_launcher(&prefs, "ssh", "lab"), LauncherChoice::Auto);
    prefs.per_app.get_mut("lab").unwrap().launcher = Some("custom:term".into());
    prefs.clients.ssh.custom.push(custom());
    assert_eq!(
        resolve_launcher(&prefs, "ssh", "lab"),
        LauncherChoice::Custom(custom())
    );
    prefs.clients.ssh.custom.clear();
    assert_eq!(
        resolve_launcher(&prefs, "ssh", "lab"),
        LauncherChoice::BuiltIn("openssh")
    );
}

#[test]
fn resolution_normalizes_protocol_and_rejects_cross_protocol_or_invalid_choices() {
    let mut prefs = TrayPreferences::default();
    for proto in ["http", "https", "web", " HTTPS "] {
        assert_eq!(
            resolve_launcher(&prefs, proto, "lab"),
            LauncherChoice::BuiltIn("system")
        );
    }
    prefs.clients.rdp.default = "mstsc".into();
    prefs.per_app.insert(
        "lab".into(),
        AppPreferences {
            launcher: Some("putty".into()),
            ..Default::default()
        },
    );
    assert_eq!(
        resolve_launcher(&prefs, "rdp", "lab"),
        LauncherChoice::BuiltIn("mstsc")
    );
    prefs.clients.rdp.default = "missing".into();
    assert_eq!(resolve_launcher(&prefs, "rdp", "lab"), LauncherChoice::Auto);
    assert_eq!(
        resolve_launcher(&prefs, "unknown", "lab"),
        LauncherChoice::Auto
    );
}

#[test]
fn builtin_paths_round_trip_and_resolve() {
    let legacy: TrayPreferences =
        serde_json::from_str(r#"{"clients":{"ssh":{"default":"putty"}}}"#).unwrap();
    assert!(legacy.clients.ssh.paths.is_empty());

    let mut prefs = TrayPreferences::default();
    prefs
        .clients
        .ssh
        .paths
        .insert("putty".into(), r#" "D:\Tools\putty.exe" "#.into());
    prefs.clients.rdp.paths.insert("mstsc".into(), "   ".into());
    let json = serde_json::to_value(&prefs).unwrap();
    let copy: TrayPreferences = serde_json::from_value(json).unwrap();
    assert_eq!(
        copy.clients.builtin_path("ssh", "putty").as_deref(),
        Some(r"D:\Tools\putty.exe")
    );
    assert_eq!(copy.clients.builtin_path("SSH", "openssh"), None);
    assert_eq!(copy.clients.builtin_path("rdp", "mstsc"), None);
    assert_eq!(copy.clients.builtin_path("telnet", "putty"), None);
}

#[test]
fn vnc_builtin_resolves() {
    let mut prefs = TrayPreferences::default();
    prefs.clients.vnc.default = "vncviewer".into();
    assert_eq!(
        resolve_launcher(&prefs, "vnc", "lab"),
        LauncherChoice::BuiltIn("vncviewer")
    );
}

#[cfg(not(target_os = "windows"))]
#[test]
fn non_windows_detection_is_empty() {
    assert!(detect_installed_clients().is_empty());
}
