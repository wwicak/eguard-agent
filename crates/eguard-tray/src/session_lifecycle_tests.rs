use super::*;

fn launch(checkout_id: i64, app_id: &str, pid: Option<u32>) -> PamLaunchEntry {
    PamLaunchEntry {
        checkout_id,
        app_id: app_id.to_string(),
        launcher_kind: "ssh".to_string(),
        process_id: pid,
        target_host: "10.0.0.5".to_string(),
        cleanup_paths: Vec::new(),
        started_at_unix: 0,
        base_url: None,
        client_exe: None,
    }
}

fn session(session_id: &str, app_id: &str) -> SessionEntry {
    serde_json::from_value(serde_json::json!({
        "session_id": session_id,
        "app_id": app_id,
    }))
    .expect("session entry")
}

#[test]
fn pam_session_ids_round_trip() {
    assert_eq!(pam_session_id(42), "pam-42");
    assert_eq!(parse_pam_session_id("pam-42"), Some(42));
    assert_eq!(parse_pam_session_id(" pam-7 "), Some(7));
    assert_eq!(parse_pam_session_id("pam-0"), None);
    assert_eq!(parse_pam_session_id("pam-x"), None);
    assert_eq!(parse_pam_session_id("sess-42"), None);
    assert_eq!(parse_pam_session_id(""), None);
}

#[test]
fn pending_approval_is_not_a_launch_failure() {
    assert!(is_pending_approval_error(
        "Checkout is Pending Approval (#3)"
    ));
    assert!(!is_pending_approval_error("PuTTY not found"));
}

#[test]
fn disconnect_pam_row_closes_app_and_all_its_launches() {
    let launches = vec![
        launch(1, "app-a", Some(10)),
        launch(2, "app-b", Some(11)),
        launch(3, "app-a", Some(12)),
    ];
    let plan = plan_disconnect("pam-1", &[], &launches);
    assert_eq!(plan.app_id.as_deref(), Some("app-a"));
    assert_eq!(plan.checkout_ids, vec![1, 3]);
    assert_eq!(plan.fallback_session_id, None);
}

#[test]
fn disconnect_tunnel_row_resolves_app_from_session_cache() {
    let sessions = vec![session("s-1", "app-b")];
    let launches = vec![launch(2, "app-b", Some(11))];
    let plan = plan_disconnect("s-1", &sessions, &launches);
    assert_eq!(plan.app_id.as_deref(), Some("app-b"));
    assert_eq!(plan.checkout_ids, vec![2]);
    assert_eq!(plan.fallback_session_id, None);
}

#[test]
fn disconnect_unknown_session_falls_back_to_session_id() {
    let plan = plan_disconnect("s-404", &[session("s-1", "app-b")], &[]);
    assert_eq!(plan.app_id, None);
    assert!(plan.checkout_ids.is_empty());
    assert_eq!(plan.fallback_session_id.as_deref(), Some("s-404"));
}

#[test]
fn disconnect_unknown_pam_row_still_cleans_that_checkout() {
    let plan = plan_disconnect("pam-9", &[], &[]);
    assert_eq!(plan.app_id, None);
    assert_eq!(plan.checkout_ids, vec![9]);
    assert_eq!(plan.fallback_session_id, None);
}

#[test]
fn disconnect_empty_session_id_does_nothing() {
    let plan = plan_disconnect("", &[session("", "app-a")], &[]);
    assert_eq!(
        plan,
        DisconnectPlan {
            app_id: None,
            checkout_ids: Vec::new(),
            fallback_session_id: None,
        }
    );
}

#[test]
fn dead_launches_only_reports_exited_pids() {
    let launches = vec![
        launch(1, "a", Some(10)),
        launch(2, "a", Some(11)),
        launch(3, "a", None),
    ];
    let dead = dead_launches(&launches, |entry| {
        if entry.process_id == Some(10) {
            ProcessProbe::Exited
        } else {
            ProcessProbe::Running
        }
    });
    assert_eq!(
        dead.iter().map(|e| e.checkout_id).collect::<Vec<_>>(),
        vec![1]
    );
}

#[test]
fn other_live_launch_keeps_the_tunnel() {
    let launches = vec![
        launch(1, "a", Some(10)),
        launch(2, "a", Some(11)),
        launch(3, "b", Some(12)),
    ];
    let alive_11 = |entry: &PamLaunchEntry| {
        if entry.process_id == Some(11) {
            ProcessProbe::Running
        } else {
            ProcessProbe::Exited
        }
    };
    assert!(app_has_other_live_launch(&launches, "a", &[1], alive_11));
    assert!(!app_has_other_live_launch(
        &launches,
        "a",
        &[1, 2],
        alive_11
    ));
    assert!(!app_has_other_live_launch(&launches, "b", &[], alive_11));
    // A launch without a PID cannot be observed, so it counts as in use.
    let no_pid = vec![launch(4, "c", None)];
    assert!(app_has_other_live_launch(&no_pid, "c", &[], |_| {
        ProcessProbe::Exited
    }));
}

#[test]
fn only_known_or_recorded_clients_may_be_terminated() {
    assert!(may_terminate_image(
        Some(r"C:\Program Files\PuTTY\putty.exe"),
        None
    ));
    assert!(may_terminate_image(
        Some(r"C:\Windows\System32\OpenSSH\SSH.EXE"),
        None
    ));
    assert!(may_terminate_image(
        Some(r"C:\Windows\System32\mstsc.exe"),
        None
    ));
    assert!(may_terminate_image(Some(r"D:\vnc\tvnviewer.exe"), None));
    assert!(may_terminate_image(Some("/usr/bin/vncviewer"), None));
    assert!(!may_terminate_image(Some(r"C:\Windows\explorer.exe"), None));
    assert!(!may_terminate_image(None, Some(r"C:\Tools\MobaXterm.exe")));
    assert!(may_terminate_image(
        Some(r"C:\Tools\MobaXterm.exe"),
        Some(r#""C:\Tools\mobaxterm.exe""#)
    ));
    assert!(!may_terminate_image(
        Some(r"C:\Windows\notepad.exe"),
        Some(r"C:\Tools\MobaXterm.exe")
    ));
}

#[test]
fn wireguard_fallback_only_for_missing_or_stale_cache() {
    assert!(wireguard_fallback_allowed(None));
    assert!(!wireguard_fallback_allowed(Some(Duration::from_secs(5))));
    assert!(!wireguard_fallback_allowed(Some(Duration::from_secs(60))));
    assert!(wireguard_fallback_allowed(Some(Duration::from_secs(61))));
}
