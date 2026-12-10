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
  - `toast.rs`: `notify_toast(Toast)` honours `general.toast`; Windows
    uses a temporary `Shell_NotifyIconW` NIF_INFO balloon on a message-only window
    (own thread, never blocks). `launch_outcome_toast` classifies granted / denied / pending
    approval / gateway unreachable. Wired for manager `connect_with` launches and tray-menu
    launches (`tray.rs::launch_bookmark_from_menu`).
- [x] **Manager page** moved out of `ui.rs` into `src/manager.html` (`include_str!` via
  `manager_html.rs`, so its tests run on every platform; `ui.rs` shrank ~220 lines).
  - Tabs: Applications · Sessions · This Device · Settings · Diagnostic · Logs · Uninstall;
    initial tab from `EGUARD_MANAGER_TAB` (`window.__EGUARD_INITIAL_TAB`).
  - Applications: search (name/app_id/host), chips All/SSH/RDP/VNC/Web, ★ favorite
    (`set_favorite`, optimistic), group headers Favorites → Recent → All applications;
    denied apps muted, policy reason as tooltip + note, Connect/Connect with… disabled.
  - Connect with… panel: launcher select (Default/Auto/built-ins/custom), account select from
    `credentials[]` (+ Manual = 0; falls back to default credential), "Remember for this app";
    sends `connect_with`. Panel is not re-rendered while a field has focus.
  - Sessions tab: app, transport, status, live duration, RX/TX (human bytes), per-session
    Disconnect → "Disconnecting…" until the session disappears from the next state push
    (10 s safety timeout); Disconnect all.
  - This Device: Connectivity section with Test connection (Controller/Gateway/DNS rows,
    OK/FAIL/UNKNOWN, detail, duration) and Export logs (shows destination path). DLP strings
    unchanged.
  - Settings: per-protocol default radios (Auto + built-ins + custom, "(detected)" hint),
    custom client table with Add/Edit/Remove (name/path/args, placeholder help, detected-client
    picker), "Detect installed clients", "Test launch" (disabled while unsaved), General
    (autostart, toasts, open manager on start, log level), Save/Reset, "Unsaved changes" +
    ● on tab. Draft survives 1 s polling; external pref changes adopted only while clean.
  - `last_action` banner for errors (dismissable); successes shown inline.
- [x] **tray.rs**: "Settings…" menu item opens the manager on the Settings tab;
  `general.open_manager_on_start` honoured at tray start; toasts for tray launches.

## Open
- [ ] Real Windows run (WebView2 visual check, balloon toast rendering) — not possible here.
- [ ] Log level setting is persisted only; tray logging still uses `RUST_LOG`/default `info`
      (main.rs owns logging init).

## How tested
- Linux harness `/tmp/eguard-u-harness` (`#[path]` includes state/prefs/ui_model/toast):
  plus `manager_html.rs`: `cargo test` → 32 passed (ordering, deny marking, credential
  fallback, validation, endpoint/wg parsing, toast classification, UTF-16 truncation, HTML
  markers/IPC names/DLP strings). Pre-existing `state::tests::wait_for_bookmark_cache_update_observes_rewrite`
  is timing-flaky (Unit S file); passes on rerun.
- JS: `node --check` on the inline script; jsdom smoke test
  `crates/eguard-tray/tests/ui/manager_smoke.cjs` (27 checks: initial tab, grouping, search,
  chips, favorite IPC, deny disable, connect_with payload, session duration/RX, optimistic
  disconnect + clear, connection rows, settings dirty/add-detected/edit/remove/reset/save
  payload keeps favorites, clean-after-save, external adopt, test_client).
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
