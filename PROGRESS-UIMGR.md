# ZTNA Manager redesign: progress

Branch `ui/manager-antislop`. Not pushed.

**Not checked:** no person has looked at the screenshots, and the page has not run in WebView2 on Windows. The model that did this work cannot view images. Layout, contrast and clipping were measured in Chromium 1208 on Linux.

## Results

| Check | Result |
|---|---|
| `node crates/eguard-tray/tests/ui/manager_audit.mjs <shots dir>` | 427 passed, 0 failed |
| `manager_smoke.cjs` (jsdom) | 23 passed, 0 failed |
| `cargo test -p eguard-tray -p pam` | 85 and 11 passed, 0 failed |
| `cargo check --target x86_64-pc-windows-gnu -p eguard-tray` (`zig cc` wrapper) | finishes; it compiles `ui.rs` but does not run it |
| Preview at 390x844 over `file://` | 15 passed, 0 failed |

The audit was also run against two deliberately broken pages (rebuild on every push, pause ignored). It failed on both, as it should.

## Findings

"Audit" means `manager_audit.mjs`.

| # | What changed | Evidence |
|---|---|---|
| 1 | Views are morphed node by node, and identical markup is skipped | Audit: focus, caret, selection, scroll, open details and node identity survive pushes and ticks |
| 2 | Each app is a native button with a separate favorite button; arrow keys, Home and End work | Audit: real key events, focus ring at every tab stop |
| 3 | The detail pane scrolls; below 640 px the list and details take turns; short windows scroll as a page | Audit: hit test of every control at 600x500, 1024x680 and 1024x680 at 200% |
| 4 | Pause keeps its own copy of the logs; Copy reports the real result | Audit: push while paused; copy success; the failure path was tested on Copy error, which uses the same function |
| 5 | Colors from DESIGN.md, no opacity | Audit: computed text contrast, field and button borders, in every view. Focus ring color was not measured, only its presence and width |
| 6 | One problem block with next step and Retry; raw text once, in Technical details | Audit, plus Rust tests for the mapping in `ui_model.rs` |
| 7 | Loading, load failure, unreadable list, no apps, no match and denied are separate | Audit, `state-*.png` |
| 8 | Header shows the agent state and the number of open applications | Audit: no "connected to" or "not connected" text |
| 9 | `lang`, title, one `h1`, labelled navs, labelled fields, polite live region | Audit: unchanged pushes are silent, a new failure is announced |
| 10 | No em dash | Audit (rendered text) and a Rust test (source) |
| 11 | Row background means selection only | Audit |
| 12 | Four main entries plus Support | Audit: all seven initial tab ids, and every nav button |
| 13 | Status card and repeated headings removed; command queue only in Diagnostics | Audit checks that Diagnostics shows the queue; the removals are by construction |
| 14 | One row per protocol with the resolved client; paths in a disclosure; sticky Save bar | Audit; resolution comes from `resolve_clients` in Rust |
| 15 | Health first, then connection test and identity; technical details closed | Audit |
| 16 | Received, Sent, Connected via; ids only in Technical details | Audit |
| 17 | Official logo at 89x36 as a data URI | Audit: natural and rendered size |

Navigation uses `nav` with `aria-current`, not ARIA tabs. Protocol disclosures open independently.

## Audit of a8e81a9

Kept unchanged: the launch error mapping, `agent_status`, `resolve_clients`, `find_launch_clients` and their tests. They were read against the launch code. One gap is covered in the page: Auto uses OpenSSH, not PuTTY, for accounts with a private key, and Settings and the app details now say so.

## antislop Delivery Gate

Design direction: `DESIGN.md`, ENERGY 1 / RHYTHM 2 / MOTION 1.

- **Block 1:** measured "no" for em dashes, overflow, contrast, missing states, keyboard access and dead controls. Every action has a recorded click. Statistics, testimonials, FAQ, media, theme toggle: not present. No source was patched by script.
- **Block 2:** no gradients, glow, glass or decorative motion. The one `box-shadow` is the selected-row marker. Pills are used for status only. Monospace is used for logs and raw errors.
- **Block 3:** the dials are set in `DESIGN.md`, and primary blue is the only accent. Focal point, whitespace and identity need a person to look: **open**.
- **Block 4:** no fabricated claims, generic calls to action or marketing words. "Looks generic" and "looks like a clone" need a person to look: **open**.

The gate is therefore **not fully clean** until the visual review is done.

## Preview

`/home/said/.hermes/cache/scratch/uimgr/manage-ztna-preview.html`, built by `build-preview.mjs` in the same folder. It reads `manager.html` and the audit fixtures, so run it again after a page change. Screenshots are in `shots/`.

## Open items

1. Visual review of the screenshots or the preview.
2. A run in WebView2 on Windows, including Narrator and 200% scaling.
3. The tray menu and tooltip in `tray.rs` still say "Not connected" when idle. They are outside this window and were not changed.
4. `cargo fmt --check` fails in `launcher.rs`, `main.rs`, `state.rs`, `toast.rs` and `tray.rs`. The `launcher.rs` line 69 case predates this branch; the others were not traced. None were reformatted here.
