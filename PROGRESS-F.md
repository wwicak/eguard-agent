# Unit F — Progress

Branch `zc/F` (base `ztna/pam` @ c4d4ff6). Not pushed.

## Commits
| Commit | Summary |
|---|---|
| 3b71b19 | pam: `SshLaunchRequest.client_path`; PuTTY/OpenSSH honour a configured path |
| 34543bf | agent-core: `CloseApp{app_id}` tray command; drop sessions the controller no longer lists |
| cdb85c4 | tray prefs: per-client `paths`, VNC Viewer built-in, validation |
| 8ef169b | agent-core: keep `client_exe` when rewriting PAM launch state |
| 9c4ce34 | tray: disconnect/exit/failure close tunnels, PID kill guard, std handles, wg probe, configured paths, browse IPC |
| b6ee54b | manager.html: Path / Browse… / Use detected rows |
| edcbba6 | tray: pending-approval launches that fail or are denied also close the tunnel |

## Items
1. **SSH terminal blank or hung from manage.** Fixed.
   - `open_manager_window` no longer forces `Stdio::null()`.
   - GUI modes (tray, manage, handle-url, open) call `detach_std_handles_for_gui()`. When `GetConsoleWindow()` is null, it sets all three std handles to null, so OpenSSH binds to its own console.
2. **Disconnect.** Done.
   - (a) PAM rows get the id `pam-{checkout_id}`.
   - (b) The 5 s tick runs `prune_exited_pam_launches`. The check-in runs on a worker thread.
   - (c) Disconnect uses `plan_disconnect`: it cleans all PAM launches of the app and queues `CloseApp`. `Disconnect{session_id}` is used only as a fallback.
   - (d) When a client exits, `release_pam_launches` queues `CloseApp` if no other live launch remains. It returns only the entries it removed, so the watcher and prune paths check in once.
   - (e) `terminate_launch_process` kills a PID only if it is alive and its image stem is a known client or the recorded `client_exe`.
   - (f) The WireGuard probe runs only if the session cache is missing or older than 60 s. `wg.exe` has a 2 s timeout.
3. **Launch-failure tunnel leak.** Fixed. `record_launch_failure` handles every launch error except "pending approval": it marks the request `failed` and queues `CloseApp` unless another live launch of the app exists. It is called from:
   - the manager (`report_launch_outcome` / `queue_open_app`);
   - the tray menu;
   - `open` and `handle-url`;
   - pending-request reconciliation.
4. **Per-client executable paths.** Done.
   - Built-in SSH, RDP (including the bastion mstsc paths) and VNC launches use the configured path first. A configured path that does not exist is an explicit error naming the Settings location.
   - `browse_executable` IPC uses `GetOpenFileNameW`.
   - `test_client` checks the configured paths first.
5. **Stale sessions after controller restart.** Done on the agent side (34543bf).

## Design notes
- Pure rules live in `session_lifecycle.rs` and are unit tested. OS probes live in `process.rs`.
- When liveness can't be determined (access denied), the process is treated as alive, so nothing is reaped by mistake.

## Verification
- `cargo test -p pam`: 8/8 pass.
- `cargo test -p agent-core -- tray_integration`: 18/18 pass. `controller_reconcile_skips_on_network_error` takes ~27 s when run alone because it waits on a connection to 127.0.0.1:9. It took ~440 s in the full run, probably because of the shared env lock (not confirmed).
- Pure tray modules (prefs, state, ui_model, session_lifecycle) pass 41/41 in a Linux harness. eguard-tray itself only builds on Windows.
- Windows type-check: `cargo check --target x86_64-pc-windows-gnu -p eguard-tray` has 0 errors. The only warnings are the pre-existing ones (dead code, unused `CustomClient`/`ztna`, unreachable statement). This needed a linker shim because no mingw toolchain is installed.
- `rustfmt --check` passes on every touched file except `main.rs` and `state.rs`. Their only diffs come from the existing file layout: in `main.rs` the base's `mod` ordering and clap enum style; in `state.rs` diffs already present at c4d4ff6. I left those untouched to keep the diff small.

## Not verified
- `tests/ui/manager_smoke.cjs` does not exist in this tree, so the manager smoke test was not run.
- Nothing has been run on Windows yet. It needs a manual check on a Windows host:
  - SSH console from Manage;
  - disconnecting a PAM row;
  - closing the client, then confirming the tunnel closes within about 5 s;
  - Browse… in Settings > Clients.
