# SECRET-IVY-004 local gateway · source-only review candidate

This review candidate deliberately does not replace the main repository's readiness service or UI, merge an earlier PR, include private environment state, or contact any provider. It reproduces the tested synthetic-only local HTTP/MCP task gateway. No live agent, real credential, actual receipt verification, Kaspa anchor, settlement, or production security is established.

**References:** Secret main `c912cdf5cba37bb68d40e61d6af612155df3f1f2`, reviewed Secret V3 `a72c243219fbddede6821f17906a72f6a857fb2d`. Blood compiler 0.0.22 (upstream immutable 0d07ddcf89721ce27cff19f8a346029fc0f28937). Exact 77-file final aggregate manifest SHA-256 `d6d1023ea81a0b458d48c9bfbe5a20edee7cd285b72f255102867408b5187943`. See `references/PINS.json`, source manifest, original source transforms and `SHA256SUMS`.

## Reproduce without publication

1. A suitable Linux reviewer environment needs Blood 0.0.22 already installed, LLVM 19/clang on PATH, pthread/libc and the existing libsodium host library, Python 3 and Python cryptography, plus permission to use isolated user/network/PID namespaces. No scripts install tools, log in, or download dependencies. Use your own reviewed `BLOOD_EXE` optionally. Avoid running with Python optimization (`-O`): assertions are checks.
2. Verify source only: `python3 -B verify_source.py`. This compares all 77 aggregate source hashes, reconstructs the exact final native HTTP/MCP transforms using the pinned main reference source, reconstructs the two-slot C from pinned reviewed V3, and checks the segregated fixture prefix. No build/state/network involvement.
3. Obtain only the four original pinned static readiness assets independently from the pinned main checkout. Do not copy any local UI state/cache/data. The assets are named and hashed in `references/PINS.json`. Supply a path containing these exact assets as `--assets`; the builder will copy only those verified files into an isolated **new** reviewer workspace. Assets are not part of this source-only candidate.
4. From this package, run `python3 -B build_review.py --dest NEW_REVIEW_DIR --assets VERIFIED_STATIC_UI_DIR`. It verifies source, creates a separate fixture build with the original single-slot V3 POSIX ABI (only prefix adaptation, independently pinned), then rebuilds the final explicit owner control, HTTP and MCP native entries with the exact original release flags. The original three checks were `blood check control-v4 --all-errors`, `blood check http --all-errors`, `blood check mcp --all-errors`. Record executable hashes and compare with `references/PINS.json`. A different native toolchain/environment may produce different binaries; do not confuse a new successful source build with byte-for-byte reproduction. The corrected helper was executed independently in a fresh offline Linux workspace: all four native executables matched their original SHA-256 pins byte-for-byte and all four static assets and three compiler checks passed. The separate transport QA receipts remain pinned to those binaries; the rebuild helper itself does not rerun transport QA.
5. In NEW_REVIEW_DIR, after matching every recorded executable pin, run the exact signed synthetic QA with a loopback-only network namespace and PID namespace. Use the names and hashes from `references/PINS.json`. Each process must run only inside the isolated namespace; no real gateway state root is passed to these fixture scripts.

```bash
cd NEW_REVIEW_DIR
outer=$(readlink /proc/self/ns/net)
http=aggregate-v4/gateway-http-final
mcp=aggregate-v4/gateway-mcp-final
owner=aggregate-v4/gateway-control-final
http_sha=$(sha256sum "$http" | cut -d' ' -f1)
mcp_sha=$(sha256sum "$mcp" | cut -d' ' -f1)
owner_sha=$(sha256sum "$owner" | cut -d' ' -f1)
unshare --user --map-root-user --net --pid --fork python3 -B prototype-v4/process-qa-resume/native_gateway_qa.py --outer "$outer" --http "$http" --http-sha "$http_sha" --mcp "$mcp" --mcp-sha "$mcp_sha" --control "$owner" --control-sha "$owner_sha"
unshare --user --map-root-user --net --pid --fork python3 -B prototype-v4/process-qa-resume/negative_contract_qa.py --outer "$outer" --http "$http" --http-sha "$http_sha" --mcp "$mcp" --mcp-sha "$mcp_sha" --control "$owner" --control-sha "$owner_sha"
unshare --user --map-root-user --net --pid --fork python3 -B prototype-v4/readiness-v4/check_readiness.py aggregate-v4 "$outer"
unshare --user --map-root-user --net --pid --fork python3 -B prototype-v4/control-v4/control_matrix.py --control "$owner" --sha "$owner_sha" --outer "$outer"
unshare --user --map-root-user --net --pid --fork python3 -B prototype-v4/control-v4/repair_floor_matrix.py --binary "$owner" --sha "$owner_sha" --outer "$outer"
unshare --user --map-root-user --net --pid --fork python3 -B prototype-v4/crash-v4/crash_run.py --outer "$outer"
```

## Runtime and evidence boundary

- The default readiness paths and status remain observational, with no task effect. Explicit local gateway mode shares a scope-pinned backend for both protocols; signed owner/caller requests, trusted host clock, actor scopes, fresh challenges, and local durable idempotency are required. No new provider API is activated.
- Workspace EX + one endpoint SH lock, scans three independent provisioned member roots before effects, persists any verified newer expected floor and checks all known ancestral pins. The selected member SH remains held through independent signed authorization and consume. This does not guarantee learning nonselected concurrent updates that have not yet been observed.
- Floor changes are checksummed marker-bound CAS; pending root errors stop mutations, and read-only status never cleans. Explicit recovery compares exact committed authentication state, refuses unknown or newer floor temps, and may discard only a verified ordinary task-ledger temp. Hostile same-UID rollback, invisible revocation, full power loss and production key custody are outside scope.
- The exact final functional QA receipt is `prototype-v4/process-qa-resume/FINAL-ACTUAL.json` (19 labeled groups, separate fixture roots and exact binary hashes). The independent final refusal conformance is `FINAL-REFUSAL-CONFORMANCE.json` (13 labeled groups). Static readiness checks in `readiness-v4/ACTUAL.json` are separate (78), owner (20 initial + 8 recovery) and FFI (36) checks are separately recorded. The actual bounded SIGKILL trials (7, each observed committed-new state) are in crash-v4/ACTUAL-SIGKILL.json; they demonstrated exact-once replay with a fresh cross-transport authorization after process exit, **not** a mid-syscall or power-loss recovery proof. Do not aggregate these unlike tests into a percentage or imply all are equivalent. Component evidence JSONs/test inputs are supplemental earlier scoped receipts, not final aggregate proof. No provisional run receipt is included.
- If recovering an interrupted floor publication remains blocked because the temporary file may contain newer signed authority, leave the workspace unavailable to tasks; a reviewer must manually review and re-observe authentic admin state before attempting owner-local repair. No implicit force-reinitialization.
- This package includes no binary or actual filesystem fixture. Source and executable identities are separately pinned; corrected reproduction helper independently rebuilt all four exact executables. See references/REBUILD-FIXED-RESULT.json. This is a byte-reproducibility result, not another full native QA pass.

Root integration lead owns final review and publication decision. Nothing here claims a merge or modifies the prior PR3.
