# PROGRESS — Unit U (tray manager UI: settings, connect-with, filters, toasts)

Branch: `zc/U` (based on `ztna/pam` + Unit S `ec98855`). Not pushed.

## Done
- [x] **Rust IPC/backend** (`ui.rs`, new `ui_model.rs`, `toast.rs`, `app.rs::set_tray_autostart`)
  - New `UiRequest`: `get_preferences`, `save_preferences{preferences}`, `detect_clients`,
    `test_client{proto,launcher}`, `connect_with{app_id,launcher,credential_id,remember}`,
    `set_favorite{app_id,favorite}`, `test_connection`, `export_logs`.
  - New `UiState` fields: `preferences`, `detected_clients[]`, `connection_test|null`,
    `last_action{kind,ok,message,at_unix}|null`; `bookmarks[]` is now `UiApp` (flattened
    `BookmarkEntry` + `protocol, favorite, last_launched_at_unix, credentials[],
    default_credential_id, policy_decision, policy_reason, denied, launcher`), ordered
    Favorites → Recent → rest.
  - Optional server fields (`credentials[]`, `credential_id`, `policy_decision`,
    `policy_reason`) are read leniently from the same bookmark cache JSON (absence tolerated).
  - `connect_with`: credential `null` = bookmark default, `0` = Manual (no PAM credential),
    `>0` = specific credential; bastion launchers kept server-enforced. `remember` writes
    `per_app[app_id]`.
  - `save_preferences` validates (custom ids unique/charset, name/path required, args
    templates render, defaults exist, log level) and preserves favorites/recents/DLP ack;
    toggling autostart updates `HKCU\...\Run\eGuardTray` (same value the installer writes).
  - `test_connection` runs on a worker thread: controller TCP connect (agent.conf
    `server_addr`), `wg show all latest-handshakes` (≤180 s = OK), DNS of bookmark host names;
    every probe bounded by 3 s.
  - `export_logs` copies `C:\ProgramData\eGuard\logs` recursively to
    `Desktop\eGuard-logs-<unix>\` (best effort, reports copied/skipped).
  - `toast.rs`: `notify(title, body)` / `notify_toast(Toast)` honour `general.toast`; Windows
    uses a temporary `Shell_NotifyIconW` NIF_INFO balloon on a message-only window
    (own thread, never blocks). `launch_outcome_toast` classifies granted / denied / pending
    approval / gateway unreachable. Wired for manager `connect_with` launches.

## Open
- [ ] Manager HTML/JS: Settings tab, Connect-with panel, search/chips/favorites, sessions
      columns, This Device test/export.
- [ ] tray.rs: "Settings…" menu item + toast wiring for tray launches.

## How tested
- Linux harness `/tmp/eguard-u-harness` (`#[path]` includes state/prefs/ui_model/toast):
  `cargo test` → 29 passed (ordering, deny marking, credential fallback, search-independent
  model, validation, endpoint/wg parsing, toast classification, UTF-16 truncation).
- Windows type-check: `cargo check -p eguard-tray --target x86_64-pc-windows-gnu` with a stub
  mingw cc (`/tmp/fakecc`, objects never linked) → no errors.
- `rustfmt --check --edition 2021` on touched files.

## Requests to Unit S
- Server/bookmark contract: please add optional `credentials: Vec<{id,label,username,credential_type}>`,
  `credential_id: Option<i64>`, `policy_decision: Option<String>`, `policy_reason: Option<String>`
  to `BookmarkEntry` (serde default). Unit U currently parses them side-by-side via
  `ui_model::BookmarkExtras`; once in `BookmarkEntry`, that shim can be removed.
- `launcher.rs` does not yet honour `LauncherChoice::Custom` / per-app prefs when launching;
  `connect_with` passes the chosen launcher id through `LaunchRequest.launcher`.
