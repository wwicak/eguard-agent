# Unit P — Bookmark credentials / policy decision → tray cache

Server contract: fe_eguard `a2f05fc42c`.

## Done
- [x] `proto/eguard/v1/ztna.proto`: `ApplicationBookmark` gained `credentials = 13`,
      `optional policy_decision = 14`, `optional policy_reason = 15`; new
      `BookmarkCredential { id, label, username, credential_type }`. Fields were appended only, nothing renumbered.
      Codegen picks it up through `agent.proto` → `import ztna.proto` (no build.rs change).
- [x] `grpc-client`: `ZtnaBookmarkEnvelope` gained `credentials: Vec<BookmarkCredential>`,
      `policy_decision/policy_reason: Option<String>`. `BookmarkCredential` is re-exported from the crate root.
      Mapped in `client_grpc.rs::bookmarks_from_pb`; empty or whitespace-only policy strings become `None`.
      Test `send_heartbeat_grpc_reuses_cached_bookmark_version` now covers credentials, `allow`, and `deny` with a reason.
- [x] `agent-core` `tray_integration.rs`: `BookmarkEntry` passes all three fields to
      `ztna-bookmarks.json` (`credentials` is skipped when empty and the policy fields when `None`; all are `#[serde(default)]`).
      `sync_tray_state` test checks the parsed struct and the raw JSON keys.
- [x] `eguard-tray` `state.rs`: `BookmarkEntry` gained the same three `#[serde(default)]` fields,
      plus a local `BookmarkCredential` struct (the tray does not depend on grpc-client). The struct literal in the
      existing test was updated. The tray doesn't compile on Linux, so I checked the struct in a standalone
      serde harness: an old cache without the fields parses, and the new fields round-trip.

## Commits
- `feat(proto): add bookmark credentials and policy decision fields`
- `feat(grpc-client): map bookmark credentials and policy decision from heartbeat`
- `feat(agent-core): pass bookmark credentials and policy decision to tray cache`
- `feat(eguard-tray): accept bookmark credentials and policy decision in cache`

## Verification
- `cargo build -p grpc-client` OK; `cargo test -p grpc-client`: 112/112 pass.
- `cargo check -p agent-core` OK; `cargo test -p agent-core tray_integration`: 11/11 pass.
- Full `cargo test -p agent-core`: 544 pass / 29 fail. **All 29 fail the same way on the pre-P base `b9762f8`**:
  - config tests (`/etc/eguard-agent` permission errors plus env-var races under parallel runs): run with
    `--test-threads=1`, base and HEAD give the same result (40 pass, the same 2 fail).
  - 15 lifecycle tests (ebpf sampling/policy, observability, det_stub, pkg_contract, ebpf_memory) fail
    identically on base and HEAD. None of them touch ZTNA, bookmarks, or the tray.
