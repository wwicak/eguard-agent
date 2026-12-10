# Unit L progress

## Plan
- [ ] Add preference-aware protocol dispatch and credential override precedence without changing legacy auto behavior.
- [x] Add reusable restrictive one-shot secret lifecycle; custom launch arguments and PAM cleanup.
- [ ] Test PAM and isolated tray harness, review Windows paths, commit small changes.

## Scope / initial findings
Owned source files: launcher.rs, pam/launch.rs, pam/types.rs only. LaunchRequest already contains credential_id and launcher in protocol.rs, so no schema edit needed there.

## Requests to Unit S
BookmarkEntry currently has neither credentials nor credential_id fields. Please add the optional server bookmark fields from the shared contract in state.rs. Until then Unit L consumes the existing launch URI credential_id as the bookmark default; per-app and explicit request overrides work independently of the credentials list.

## Milestone 1 — PAM secret primitive
- Added OneShotSecret RAII lifecycle: exclusive unique file creation, Unix 0600 / Windows icacls applied before writing, removal on failed launch/drop, child exit, or 30-second timeout.
- Explicit PuTTY selection is no longer silently redirected to OpenSSH for PEM keys; returns an actionable incompatibility error instead. Auto retains the existing PEM → OpenSSH behavior.
- Missing SSH clients explain how to change Settings > Clients.
- Tested: `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=cc cargo test -p pam -j 2` (5 passed); matching `cargo check -p pam -j 2` passed.

## Verification
Host tray build is known blocked by unconditional Windows UI imports; isolated actual-source harness is used rather than changing unowned code. Final launch-layer verification follows in milestone 2.
