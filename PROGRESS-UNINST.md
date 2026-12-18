# Protected Windows uninstall — progress

Branch `uninst/agent`. Server-side counterpart: `fe_eguard-uninst` (issues the
one-time `uninstall-*` token, max_uses=1, TTL 15 min; validate endpoint only
accepts `uninstall-*` records).

## Design

The MSI is the **single enforcement point**. Every path runs

```
msiexec /x {ProductCode} EGUARD_UNINSTALL_TOKEN="<token>"
```

and the deferred, no-impersonate custom action `CaAuthorizeUninstall` runs
`eguard-agent.exe uninstall-authorize --token "<token>"` after
`InstallInitialize`, i.e. before `StopServices`/`RemoveFiles`. Only that action
consumes the token; callers never pre-validate. A non-zero exit
(`Return="check"`) makes the install script roll back → msiexec exit **1603**.
Condition: `REMOVE~="ALL" AND NOT UPGRADINGPRODUCTCODE` (a MajorUpgrade
removing the old product is not gated). A bare `msiexec /x` without the
property passes an empty token → exit 2 → refused.

| Path | Entry | Token source |
|---|---|---|
| Respond Center | remote `uninstall` command → `apply_uninstall` | `command_data.uninstall_token` (server-injected) |
| Tray | Manage › Uninstall tab | user paste |
| Apps & features | `UninstallString = "…\eguard-tray.exe" --uninstall` → same tab | user paste |

## Commits

- `3df5d29` grpc: `UninstallParams.uninstall_token = 3`, mapped to payload `uninstall_token`.
- `c99c54d` + `4155e2c` agent: `uninstall-authorize` subcommand.
  - Server host resolved read-only like the agent (`agent.conf` `[agent] server_addr|server`,
    `[server] address/grpc_port`, valid `bootstrap.conf` overrides, env only when unset or
    `EGUARD_SERVER_ADDR_FORCE`).
  - POST `https://<host>:<EGUARD_AGENT_UPDATE_HTTPS_PORT|1443>/api/v1/agent-install/uninstall-token/validate`
    with `X-Uninstall-Token`; fallback `http://<server_addr host:port>/…` (Caddy h2c / plain 50053)
    only when that port differs — mirrors `resolve_update_base_url`.
  - 401/403 → stop (no fallback). Transport errors/other statuses → next candidate.
  - Exit: 0 = HTTP 200 `{"status":"validated"}`; 2 = invalid/expired/used/malformed; 3 = unreachable;
    4 = no server configured. One-line stderr reason, token never printed. Service not required.
  - **TLS choice:** `danger_accept_invalid_certs(true)`, no redirects, 5 s connect / 15 s total.
    The 1443 web cert is self-signed and does not chain to the agent mTLS CA (same as
    windows-bootstrap and the old uninstall.ps1). Acceptable because the token is one-time and
    only the SYSTEM CA (admin-only config) sends it; an attacker on-path could at most burn a token.
- `12f9980` agent: remote uninstall.
  - `allow_remote_uninstall=false` (any OS) → status `failed`, detail
    `remote uninstall is disabled by policy (response.allow_remote_uninstall=false)`.
  - Windows: requires `uninstall_token` (no `auth_token` fallback; enrollment-hash check skipped),
    token must be printable ASCII without `"`/`\`, ≤256. Product code via
    `MsiEnumRelatedProductsW` (UpgradeCode). After ~10 s a detached
    `msiexec /x {code} EGUARD_UNINSTALL_TOKEN="…" /qn /norestart /l*v C:\Windows\Temp\eguard-remote-uninstall.log`
    (DETACHED|NEW_PROCESS_GROUP|BREAKAWAY_FROM_JOB, retry without breakaway). Ack:
    `remote uninstall initiated: msiexec in ~10s (log …)`. Logged command shows `<redacted>`.
    `EGUARD_UNINSTALL_DRY_RUN` → `remote uninstall dry-run: would run …`.
  - Linux path unchanged (enrollment-bound `auth_token`, dpkg).
  - **Default:** `allow_remote_uninstall` stays `false` on Windows. `ResponseConfig::default()`
    hardcodes it and there is no per-OS default mechanism; enable via policy.
- `c965235` tray.
  - `uninstall.rs`: pure `normalize_token`, `is_product_code`, `msiexec_uninstall_params`,
    `UninstallOutcome::from_exit_code` (0/3010/1641 success, 1602/1223 cancelled,
    1603 "Token invalid, expired or already used", 1618 busy, else generic with code) + tests.
  - Windows: `ShellExecuteExW` `runas` `C:\Windows\System32\msiexec.exe … /qb /norestart`
    with `SEE_MASK_NOCLOSEPROCESS`, `WaitForSingleObject`, `GetExitCodeProcess`; declined UAC
    → Cancelled. Runs on a worker thread; the page polls `uninstall_status`. No PowerShell.
  - `eguard-tray --uninstall` opens the manager on the Uninstall tab without the single-instance
    mutex (runs alongside the tray) and exits when the window closes.
  - Copy: "Enter the one-time uninstall token from your administrator."
- `b17d3f2` installer.
  - `EGUARD_UNINSTALL_TOKEN` `Secure="yes" Hidden="yes"`.
  - `CaAuthorizeUninstall`: native EXE CA (`FileRef="FilAgentExe"`, `ExeCommand`,
    `Execute="deferred"`, `Impersonate="no"`, `Return="check"`, `HideTarget="yes"`).
    **Why this pattern:** for a deferred type-18 CA the `Target` (ExeCommand) is formatted when
    the action is *scheduled* in the immediate script, so `[EGUARD_UNINSTALL_TOKEN]` resolves
    without a separate set-property/CustomActionData action; `HideTarget` keeps the formatted
    target (token) out of the log. This deliberately deviates from the originally planned
    immediate set-property CA + CustomActionData: same security properties, one action less.
    The formatted target also lives in the temporary install script under
    `%WINDIR%\Installer` (SYSTEM/Administrators only, deleted after the transaction).
    WixQuietExec was rejected: it needs the Util extension and
    logs its command line.
  - `ARPSYSTEMCOMPONENT=1`; `HKLM\…\Uninstall\eGuardAgent` (DisplayName, DisplayVersion,
    Publisher, DisplayIcon=tray exe, InstallLocation, NoModify=1, NoRepair=1,
    UninstallString `"[INSTALLFOLDER]eguard-tray.exe" --uninstall`).
  - `uninstall.ps1` installed into `INSTALLFOLDER` (`$(sys.SOURCEFILEDIR)`, so no build-script change).
  - `uninstall.ps1` rewritten: no own validation; product code via `WindowsInstaller.Installer`
    `RelatedProducts` (registry fallback); `msiexec /x … EGUARD_UNINSTALL_TOKEN="…" /qb|/qn /norestart /l*v %TEMP%\eguard-uninstall.log`
    (`/qn` with `-Quiet` or non-interactive); 1603 → "Uninstall was refused: token invalid,
    expired or already used (or server unreachable)"; leftover cleanup only after success.

## Checks run (Linux dev box)

```
export PATH=$HOME/.cargo/bin:$PATH CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=cc
cargo test -p eguard-tray                                  # 76 passed
cargo test -p agent-core --bin agent-core -- uninstall     # 29 passed
cargo test -p grpc-client                                  # 113 passed
python3 -c 'import xml.dom.minidom,sys; xml.dom.minidom.parse(sys.argv[1])' installer/windows/eguard-agent.wxs  # well-formed
```

`uninstall-authorize` smoke-tested against a local fake server: exit 4 (no config), 0 (good
token), 2 (403 `invalid_uninstall_token`), 0 (`--token -` via stdin), 3 (unreachable).

**Windows cross-check** (no mingw on the box) using zig 0.13.0 as the C compiler:

```
# /tmp/zigwin-cc: strips --target=* and execs `zig cc -target x86_64-windows-gnu "$@"`
CC_x86_64_pc_windows_gnu=/tmp/zigwin-cc AR_x86_64_pc_windows_gnu="/tmp/zig-linux-x86_64-0.13.0/zig ar" \
  cargo check --target x86_64-pc-windows-gnu -p agent-core -p eguard-tray   # OK, no new warnings
```

**Not run locally:** `wix build` (no wix/dotnet), PowerShell parse (no pwsh), any Windows
runtime test, live server (157.10.160.90:1443 unreachable from dev box; SSH host key
verification failed). The release workflow builds the MSI with WiX 5.0.2 unchanged.

## Windows test plan

Prereqs: build MSI from this branch (`tools/winbuild/build.ps1` or release workflow); enroll
the VM against the server built from `fe_eguard-uninst`. Generate tokens in the web GUI
(agent › uninstall token) unless noted.

0. Install / ARP
   - `msiexec /i eguard-agent-<v>-x64.msi SERVER_URL=… ENROLLMENT_TOKEN=…` → service running.
   - Apps & features shows exactly one "eGuard Endpoint Security Agent" (publisher eGuard,
     tray icon, no Modify/Repair). `C:\Program Files\eGuard\uninstall.ps1` exists.
1. Enforcement (direct msiexec, elevated cmd)
   - `msiexec /x {code} /qn /l*v %TEMP%\a.log` → exit 1603, agent still installed/running;
     log shows `CaAuthorizeUninstall` returned non-zero and rollback.
   - `msiexec /x {code} EGUARD_UNINSTALL_TOKEN="wrong-token-123" /qn /l*v %TEMP%\b.log` → 1603.
   - `findstr /i "<token>" %TEMP%\*.log` with a real token used below → **no match**
     (expect `EGUARD_UNINSTALL_TOKEN = **********` / hidden).
   - Upgrade: install v+1 MSI over it → succeeds without a token.
2. Path 2 — Tray › Manage › Uninstall
   - Empty → "Enter the one-time uninstall token from your administrator."
   - Wrong token → UAC → msiexec basic UI → "Token invalid, expired or already used"; agent intact.
   - Decline UAC → "Cancelled".
   - Valid token → success message; service, Program Files\eGuard and ARP entry gone.
   - Reinstall; reuse the same token → refused (max_uses=1).
3. Path 3 — Apps & features › Uninstall
   - With tray running: clicking Uninstall opens a second manager window on the Uninstall tab;
     closing it exits that process only (tray stays).
   - Valid token → removed. Also run `"C:\Program Files\eGuard\eguard-tray.exe" --uninstall`
     from a non-admin shell → same window.
4. Path 1 — Respond Center
   - Policy `response.allow_remote_uninstall=false` → command status failed, detail
     `remote uninstall is disabled by policy (response.allow_remote_uninstall=false)`.
   - Enable it, send Uninstall → ack `remote uninstall initiated: msiexec in ~10s (log
     C:\Windows\Temp\eguard-remote-uninstall.log)`; ~10 s later the agent is removed; log
     contains no token. Agent log shows `<redacted>`.
   - Expired token (delay delivery > 15 min, or replay) → msiexec 1603 in the log; agent stays.
   - `EGUARD_UNINSTALL_DRY_RUN=1` on the service → `remote uninstall dry-run: would run …<redacted>`.
5. uninstall.ps1 (elevated PowerShell)
   - `& 'C:\Program Files\eGuard\uninstall.ps1' -UninstallToken bad` → throws "Uninstall was
     refused: …"; nothing cleaned up.
   - With a valid token → MSI removed, then leftovers cleaned; `-KeepData` keeps ProgramData.
6. Server unreachable (block 1443 + 50052 outbound) with a valid token → 1603 everywhere,
   token not consumed; unblock and the same token works.
