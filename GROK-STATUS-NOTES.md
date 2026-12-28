# SECRET-GROK-001 status note

Assignment: SECRET-GROK-001 from the owner comment on Secret pull request 6. Base is exact `origin/main` `deeb8ff4f97971fc591c9ca03a825d68b94f0353` (merge of pull request 19). No newer Grok assignment id is in `ARCHITECT.json`. This branch does not replace BK-GROK-008 and does not touch BLOOD-KASPA.

## Source and test ownership

Secret stays a separate repository from the node. Roles below are collaboration labels, not capabilities.

| Path | Owner | What is already true on this main | This branch |
| --- | --- | --- | --- |
| `ARCHITECT.json`, `docs/integration-blueprint.md`, `docs/integration-contract.json`, `docs/protocol.md`, `docs/threat-model.md`, `docs/acceptance.md` | dot | Architecture and the integration queue. `coordination.latest_verified_main` is still `3f5f30cecb42a0a96227ab05c43d1b94fb8f88bb`. | Read only. Not edited. |
| `ui/`, `docs/workspace-app-contract.md` | dot (`SECRET-APP-001`) | Premium demo. MCP example is the placeholder command `/absolute/path/to/secret-mcp` with `args: []`. Receipt inventory is labeled unavailable. Browserless status boundary is already tested. | Read only. No mock frontend work. |
| `service/mcp/`, `service/http/`, `service/workspace.blood` | dot (`SECRET-APP-001`); Ivy 004 reused them | Native status-only MCP `secret.status` and loopback `GET /v1/status`. Shared payload is `secret.mcp.status_json`. Writes, foreign host, origin, authorization, and cookie are refused. Linux receipts: MCP 31/31 subprocess, HTTP 19/19 in a net namespace. | Not modified. No second server. |
| `service/tasks/`, `service/receipts/`, `service/relay/` | dot | Canonical task codec, membership batches, and the early local relay. Not task authority by themselves. | Read only. |
| `prototype-v4/` | Ivy (`SECRET-IVY-004`, merged as a bounded prototype) | Encrypted scoped local HTTP/MCP task acceptance, one effect, one local receipt, pre-ack SIGKILL retry. Directional correlation gate is false. | Not modified. |
| `service/durable-relay/`, `service/relay-ack-review/`, `service/relay-auth-ack-lab/`, `service/relay-auth-ack-pipe/`, `service/relay-receiver-inbox/`, `service/relay-multi-inbox/`, `service/relay-inbox-query/`, `service/relay-inbox-selection/`, `service/relay-inbox-retained-batch/`, `service/relay-inbox-retained-batch-capacity/` | dot transport labs; Ivy 006 may reuse later | Synthetic local queue, recipient ack, inbox, and up-to-eight historical receipt witnesses. No provider, anchor, or HTTP/MCP inventory authority. | Read only. |
| `service/task-wire-lab/`, `service/receipt-wire-lab/` | Ivy / dot labs | Synthetic encrypted task wire and signed receipt wire. No execution authority. | Read only. |
| `service/public-capacity-receipt-check/` | dot (pull request 19) | Offline public aggregate receipt check. | Read only. |
| `tools/verify_secret_v3_hermetic.py` | dot | Architect V3 verifier. | Not run and not duplicated. |
| `tools/grok_status_roundtrip.py` | Grok Build, this assignment | Missing on main. | Added. Throwaway client only. |

`SECRET-IVY-005` is still a partial checkpoint with no source on this main. `SECRET-IVY-006` stays queued behind it. `SECRET-IVY-007` describes the same status-only MCP config shape; this branch does not take Ivy's V5 work and does not edit client settings.

## Breakthrough order

1. Done here: status-only MCP config round-trip plus the existing native `/v1/status` endpoint, using one throwaway synthetic client. Exact status fields and the existing refusals.
2. Do not do next: retry the restricted Ivy 005 fixture, open an Ivy 005 source pull request from this branch, or start Ivy 006 recipient delivery.
3. After architect review of 005, Ivy still owns directional epoch, nonce, correlation, and sequence binding on the existing task ledger.
4. Only after that review, Ivy 006 may connect the existing durable relay to separate provisioned inboxes. Do not add a parallel relay.
5. A real Claude, Codex, or Grok client connection remains unauthorized. The UI placeholder must not be reported as connected.

No server defect turned up. The binaries already expose one read-only status tool and refuse the other names. The missing piece was a client that consumes `mcpServers.secret` with a real absolute path containing a space and `args: []`, then calls both existing entry points.

## Files changed

- `tools/grok_status_roundtrip.py` refuses any MCP or HTTP binary whose SHA-256 is not in `tools/STATUS-PROVENANCE.txt`
- `tools/STATUS-PROVENANCE.txt` records the existing MCP and HTTP source pins and the two Windows release binaries
- `docs/V4-CORRELATION-CONTRACT.md` names the public V4 ledger and the epoch-plan owner. It does not implement the missing flow.
- `GROK-STATUS-NOTES.md` (this note)

No Blood source, UI, package manifest, or `.blood` cache is changed. Build outputs stayed under gitignored `build/`.

## Commands and results

Toolchain: Blood 0.0.22, `BLOOD_TOOLCHAIN_AUTO=0`, `BLOOD_OFFLINE=1`, `BLOOD_NO_VERDICT_CACHE=1`, LLVM clang, Visual Studio 2022 BuildTools `vcvars64`. Cache db: `build/blood-db`.

| Command | Result |
| --- | --- |
| `git fetch origin main`; branch `grok/secret-grok-001` from `FETCH_HEAD` | `deeb8ff4f97971fc591c9ca03a825d68b94f0353` |
| `blood --db build/blood-db build --release -o build/secret-mcp.exe` from `service/mcp` | pass, `secret.mcp.main` |
| `blood --db build/blood-db build http --release -o build/secret-http.exe` from `service` | pass, `secret.http.main` |
| `python -B tools/grok_status_roundtrip.py build/secret-mcp.exe build/secret-http.exe ui` | pass, 36 checks, 0 failed |

The 36 checks covered: JSON written and read back; command absolute, containing a space, and not the UI placeholder; empty `args`; refusal of extra args and of a second inventory server; legacy initialize capabilities `tools.listChanged=false` and server `secret-blood-local` `0.2.0`; tools list only `secret.status`; exact status object (`messageDelivery` false, `authenticatedAgents` false, `kaspaAnchor` `unconfirmed`, `settlementEnabled` false); refusal `-32602` for `secret.submit_result`, `secret.list_tasks`, `secret.accept_task`, `secret.read_receipt`, `secret.read_task`, and unexpected status arguments; second initialize `-32600`; discovery versions `2026-07-28` and `2025-11-25` with private uncached capabilities; the same modern status and write refusal; clean MCP exit; loopback banner; `GET /v1/status` 200 equal to the MCP object; `POST /v1/status` 405 `Read only`; foreign host, bearer authorization, cookie, and foreign origin 403 `Refused`; loopback origin 200; `/v1/assignments`, `/v1/receipts/synthetic`, and `/../../secret` 404 `Not found`.

The temporary executable copy and config file were deleted by the test. No provider configuration was written.

The client now refuses an MCP or HTTP file whose SHA-256 differs from `tools/STATUS-PROVENANCE.txt`. Those pins are `1718d522acc620837d8d911472683dc512f182d6179954daa51de92627760a6f` for `secret.mcp.main` and `9e127e80271a3d6f8e6846c1bc535574f94ecf89a9671ba2a54268a48d62fbe6` for `secret.http.main`. The ten source rows are the existing `service/mcp/SOURCE-SHA256.txt` and `service/http/SOURCE-SHA256.txt` entries, rechecked against git blobs. The binaries were not rebuilt for this pin. Linux `verify_stdio.py` and `verify_http.py` remain the separate published receipts.

`docs/V4-CORRELATION-CONTRACT.md` is the public contract only. The V4 gateway remains the task-ledger owner, and `service/durable-relay/` remains the proposal-only epoch owner. Directional correlation stays unbound. Ivy 005 is not claimed complete.

## Limits

- Not run: `service/mcp/verify_stdio.py` (uses `select` on pipes; 31 Linux checks remain the published MCP receipt) and `service/http/verify_http.py` (requires a Linux network namespace; 19 isolated HTTP checks remain the published HTTP receipt). This Windows run is an additional local client, not a replacement of those receipts.
- Not run: Blood VM or native package tests. The exercised behavior is the built release binaries.
- Not claimed: provider connection, inventory, task effect, recipient delivery, credential use, live Kaspa, funds, or a public listener. The HTTP process was the existing localhost binder and was killed at the end of the test.
- `SECRET-IVY-005` and `SECRET-IVY-006` were not started.

## Pull request boundary

No test failure blocks review of this limited client. Do not merge it as production enablement, as a substitute for the Linux namespace receipts, or as progress on Ivy 005/006. The review target is this branch. The architect report is the pull request comment, not this note.
