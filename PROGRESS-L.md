# Unit L progress

## Plan
- [x] Add preference-aware protocol dispatch and credential override precedence without changing legacy auto behavior (bookmark schema handoff remains below).
- [x] Add reusable restrictive one-shot secret lifecycle; custom launch arguments and PAM cleanup.
- [x] Test PAM and isolated tray harness, review Windows paths, commit small changes.

## Scope / initial findings
Owned source files: launcher.rs, pam/launch.rs, pam/types.rs only. LaunchRequest already contains credential_id and launcher in protocol.rs, so no schema edit needed there.

## Requests to Unit S
BookmarkEntry currently has neither credentials nor credential_id fields. Please add the optional server bookmark fields from the shared contract in state.rs. Until then Unit L consumes the existing launch URI credential_id as the bookmark default; per-app and explicit request overrides work independently of the credentials list.

## Milestone 1 — PAM secret primitive
- Added OneShotSecret RAII lifecycle: exclusive unique file creation, Unix 0600 / Windows icacls applied before writing, removal on failed launch/drop, child exit, or 30-second timeout.
- Explicit PuTTY selection is no longer silently redirected to OpenSSH for PEM keys; returns an actionable incompatibility error instead. Auto retains the existing PEM → OpenSSH behavior.
- Missing SSH clients explain how to change Settings > Clients.
- Tested: `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=cc cargo test -p pam -j 2` (5 passed); matching `cargo check -p pam -j 2` passed.

## Milestone 2 — preference-aware launch dispatch
- Central dispatch resolves all four protocols through Unit S's real resolver before invoking existing protocol launchers. Request launcher overrides are temporary per-app selections; legacy bastion requests remain server workflows. HTML5 uses the existing browser-terminal session path.
- Custom clients render argv without a shell, resolve executable / executable working directory, and start a new Windows console. PAM passwords are only written when password_file is requested; otherwise an info message tells the user to enter the password manually. Secret cleanup starts regardless of bookkeeping write success. Custom child exit also checks in PAM credentials; recovery state tracks the one-shot file path.
- Active cached session IDs populate session_id; unresolved session placeholders error through render_args rather than inventing a value.
- Credential precedence: explicit request override → remembered account → bookmark launch-URI default. Bookmark server fields are still a Unit S handoff (above), not silently added to unowned state.rs.
- Forced mstsc validates availability and provides an actionable settings message. Auto keeps the existing fallback.

## Verification / review
- `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=cc cargo test -p pam -j 2`: **5 passed**.
- `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=cc cargo check -p pam -j 2`: passed.
- Isolated Cargo harness `/tmp/eguard-l-harness` imports actual launcher.rs, prefs.rs, state.rs, protocol.rs and actual PAM crate; only the platform URL opener is stubbed (never invoked by tests). `cargo test --manifest-path /tmp/eguard-l-harness/Cargo.toml -j 2 -- --test-threads=1`: **30 passed**, including protocol/preference resolution, credential precedence, argument rendering with a real secret file and fake exited child, plus existing launch/state/protocol tests. The entire host launcher module is typechecked, not copied/extracted logic.
- Crate-level tray commands intentionally not rerun per Linux caveat: tao/tray-icon host imports are already known broken. Windows target unavailable; Windows build host remains the compile/runtime gate for process creation and icacls. Carefully reviewed CommandExt gating and existing ACL helper reuse.
- `rustfmt --edition 2021` on the two owned changed source files; `git diff --check` clean.
- No source files outside ownership changed. types.rs requires no changes: LaunchRequest already has both overrides in protocol.rs. No push performed.

## Open
- Unit S must add optional bookmark credential/policy fields and ensure bookmark launch_uri carries the backward-compatible default credential, or wire that new field into launch_bookmark after merge. This worktree has no such fields, so direct server-field consumption cannot be compiled here without violating ownership.
- Pending-approval persistence currently stores launcher but not credential_id (existing LaunchRequestEntry schema, Unit S owned). Explicit credential selection during approval replay needs that schema extension to retain a non-default account; synchronous approved launches honor it now.
