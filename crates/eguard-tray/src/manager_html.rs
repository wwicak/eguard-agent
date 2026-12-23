//! Static markup for the ZTNA manager window (WebView2).
//!
//! Kept separate from `ui.rs` so the page can be checked on every platform; the
//! page talks to Rust only through `window.ipc.postMessage` (`UiRequest`) and
//! `window.__EGUARD_SET_STATE` (`UiState`).

const MANAGER_HTML: &str = include_str!("manager.html");

pub fn manager_html() -> &'static str {
    MANAGER_HTML
}

#[cfg(test)]
mod tests {
    use super::manager_html;

    #[test]
    fn manager_html_contains_local_dlp_alert_and_acknowledge_action() {
        let html = manager_html();
        assert!(html.contains("DLP alert detected"));
        assert!(html.contains("Acknowledge local alert"));
        assert!(html
            .contains("Status is local only; document content and evidence stay on the endpoint."));
    }

    #[test]
    fn manager_html_has_new_tabs_and_ipc_messages() {
        let html = manager_html();
        for tab in [
            "applications",
            "sessions",
            "device",
            "settings",
            "diagnostic",
            "logs",
            "uninstall",
        ] {
            assert!(
                html.contains(&format!("<section id=\"{tab}\" class=\"tab")),
                "missing tab {tab}"
            );
        }
        for message in [
            "save_preferences",
            "detect_clients",
            "test_client",
            "connect_with",
            "set_favorite",
            "test_connection",
            "export_logs",
            "disconnect",
            "disconnect_all",
            "open_app",
            "retry_app",
            "acknowledge_dlp",
            "browse_executable",
            "uninstall_with_token",
            "refresh",
        ] {
            assert!(
                html.contains(&format!("type:'{message}'"))
                    || html.contains(&format!("type:\\'{message}\\'")),
                "missing IPC {message}"
            );
        }
        for marker in [
            "Remember for this app",
            "Detect installed clients",
            "Test launch",
            "Unsaved changes",
            "Disconnecting…",
            "__EGUARD_INITIAL_TAB",
        ] {
            assert!(html.contains(marker), "missing marker {marker}");
        }
    }

    #[test]
    fn manager_html_loads_nothing_external_and_has_no_em_dash() {
        let html = manager_html();
        assert!(html.contains("default-src 'self' 'unsafe-inline' data:"));
        for external in ["src=\"http", "href=\"http", "url(http", "@import"] {
            assert!(!html.contains(external), "external resource: {external}");
        }
        assert!(!html.contains('\u{2014}'));
    }

    #[test]
    fn manager_html_never_embeds_secret_fields() {
        let html = manager_html();
        assert!(!html.contains("password_value"));
        assert!(!html.contains("temp_token"));
    }
}
