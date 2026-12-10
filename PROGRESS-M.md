# Unit M — concurrent ZTNA sessions

## Done
- **Session table** (`agent-core/src/lifecycle/ztna_sessions.rs`): a pure state machine keyed by `app_id`, behind a `TunnelBackend` trait.
  - The backend always gets the complete grant set: one `eguard-ztna` interface carrying the union of allowed IPs.
  - A route fingerprint skips re-applies when routes, peers and endpoint are unchanged (e.g. TTL renewals).
  - A failed apply leaves the other sessions untouched; the rejected session is handed back so the caller can stop its listener and release the grant.
  - TTL renewal (at 80% of TTL, with backoff), expiry and idle timeout are per session. `ttl_seconds <= 0` means no local renew or expiry.
- **Runtime** (`ztna_tunnel.rs`, `tray_integration.rs`, `runtime.rs`):
  - `OpenApp` adds or refreshes one app's session without stopping the others. A duplicate open with the same target is ignored.
  - `Disconnect{session_id}` closes only that session: its routes, listener and grant. The target is dropped, so it is not re-requested.
  - `DisconnectAll` and `AgentRuntime::shutdown` release **all** sessions and remove the tunnel.
  - `DisableTransport` stops all sessions but keeps the targets, so they are re-requested after the request interval.
  - Idle teardown and TTL expiry re-queue the app after one interval, the same as the legacy single-session behaviour.
  - The configured `ztna_app_id` is seeded once at startup as the initial target.
  - Extra local forwards use ephemeral ports when a fixed bind port is already in use.
- **Heartbeat:** `ztna_sessions` lists all sessions.
  - In gRPC, transport maps to the `ZtnaTransport` enum. The WIP had wireguard and TLS swapped; this is fixed and tested.
- **Tray cache:** `ztna-sessions.json` lists all local sessions, enriched with controller stats. It falls back to the controller list when there are no local sessions.
- **WireGuard config (`ztna/src/windows_tunnel.rs`):** merged renderer with one `[Peer]` per gateway; conflicting route owners are rejected. A single grant renders byte-identical to the legacy config (tested). The renderer tests now also run on Linux.
- **Windows blip:** documented in `apply_windows_tunnel_grant` and in the `ztna_tunnel.rs` module docs. Any change to the session set reinstalls the service, which interrupts all sessions for about 1 s. Local listeners stay up.
- **Pre-existing failures fixed** (they also failed on base f2bbda9):
  - grpc-client: port-fallback test and RPC-count test.
  - Tray tests: DLP fixture and bookmark fixture. Their failure poisoned the shared env lock and cascaded into the other tray tests.
  - Real bug: Refresh used to blank the tray bookmark cache. It now keeps the last good cache.

## Open
- **`AgentRuntime::shutdown()` is never called.** On base and here, `main.rs` exits without calling it, so release-on-shutdown only works once `main.rs` (outside the owned files) calls `runtime.shutdown().await` after the tick loop.
- **Windows code is not compiled locally.** The mingw toolchain is missing, so `cargo check --target x86_64-pc-windows-gnu` fails in `ring`. It needs a Windows CI run.
- **HTTP heartbeat** does not serialize `ztna_sessions`. The server's HTTP heartbeat schema is unknown and the server is out of scope.
- **Per-session byte counters** stay 0 in the heartbeat. A shared WG interface cannot attribute bytes per app; the tray shows the controller's stats instead.
- **Agent-wide failures unrelated to ZTNA** (also failing on base): config tests that need root, and some eBPF policy/sampling tests.

## How tested
- `cargo test -j 6 -p ztna -p grpc-client`: green (112 + 7).
- `cargo test -j 6 -p agent-core -- ztna tray_integration heartbeat`: green (29). This includes the 11 `ztna_sessions` fake-backend tests:
  - two-app union, disconnect one, disconnect all
  - TTL expiry of one session, per-session renewal, failed apply
  - single-session legacy lifecycle
- Runtime-level tray tests:
  - Disconnect by session id keeps the other session.
  - Cache and heartbeat list both sessions.
  - OpenApp queues without stopping others.
  - DisconnectAll clears everything.
