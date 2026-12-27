# Authenticated local task services: review sources

Scope: Secret only. This is not a Blood-Kaspa node change. The only supported review setting is a disposable local Linux workspace with synthetic identities and no external services. A receipt produced here is not a Kaspa confirmation. There is no provider access, chain authority, payment, or deployment.

**What the corrected gateway does:** an authorized agent sends an encrypted task through the existing HTTP or MCP service. If the MCP process dies after its task ledger is committed and before the calling client sees any reply bytes, a new process accepts the identical, still-authorized signed request, returns the same durable result/signature, and does not execute another task. This was tested on actual separate native processes. An HTTP retry with its own audience-specific authorization returned the same logical result. The receipt is an authenticated, independently checked local acknowledgement by a provisioned member, not receipt of delivery by a second party.

## What is pinned

| Input | Exact revision |
|---|---|
| Current Secret main (service and architect verifier) | `5a3f3c9a559843c0dc8b4dbf8715ee6da9bc81e2` |
| Existing reviewed Secret V3 (PR #3) | `a72c243219fbddede6821f17906a72f6a857fb2d` |
| Existing reviewed Secret V2 (PR #2) | `aa10288afe323b7976c13b4a12cc111e186a80e1` |
| Existing reviewed Secret V1 | `eefb4d84dab8d7547663de519887cadc917b8cfa` |
| Original V4 plaintext-gateway baseline, complete SHA256SUMS digest | `9582248413845f9ffe04857a2e9d119f74e1d781f881111ac9610c8577727096` |

Main has the canonical task codec, existing HTTP/MCP service entry points, and the architect's hermetic verifier. It does **not** contain the complete V3 dependency tree. Reviewers need both Git revisions in their local Secret Git object store; adding a reference to unmerged PR3 is not merging that PR. No tool here downloads dependencies. The checkout's existing default readiness services and UI are not overwritten.

## Reproduce the prerequisites

1. From the pinned main, run the **existing** `tools/verify_secret_v3_hermetic.py` using the architect's own directions in `docs/reviews/ivy-pr3-hermetic.md`. The Git object store, Blood compiler, clang/LLVM 19, libsodium, Python dependencies and unprivileged namespace support must already be available; use synthetic/private temporary roots. The unmodified verifier was run for this review; see `evidence/hermetic-v3/`. This checks **V3**, not V4.
2. Compile/run only in a disposable Linux environment with no external network. To reconstruct the preserved, previously checked V4 baseline:

   ```sh
   python3 -I -B prototype-v4/assemble_baseline.py --repo "$SECRET_GIT" --dest "$NEW_BASELINE_DIR"
   python3 -I -B "$NEW_BASELINE_DIR/verify_source.py"
   ```

   `$SECRET_GIT` is the Git checkout or bare object store of Secret, containing both pinned commits. `$NEW_BASELINE_DIR` must not exist. Do not use `python -O`. `baseline-map.json` records the source, upstream Git blob when applicable, and expected content digest of **every** assembled file. The assembler never runs the network, publishes anything, starts a service or writes to the supplied Git repository. All 133 original files and their original manifest must match; all 77 native source files and both router transforms are separately rechecked. The final router sources are generated from the exact existing service sources. Routes, wire/crypto, ordinary task codec and UI are not reimplemented here.
3. To repeat the original baseline's native tests, see the *materialized baseline's* README and the four pinned binary and readiness asset digests under `references/`. Inputs under `baseline/` are the unique release sources and earlier evidence only. References to the historical V4 main identify the original run; `baseline-map.json` records the same service bytes as found on current main.

## Evidence boundaries

The original baseline proves scoped signed local requests, typed task operations, and durable task metadata. Its read-receipt operation returns a notice commitment, not a verified receipt. Previously observing an already committed task after a kill does **not** establish that the client never received the acknowledgement. Retrying with a freshly signed challenge is **not** a byte-identical retry of a request. For these reasons the historical baseline and the V3 prerequisite cannot establish the independent V4 acceptance gate.

## Reproduce the corrected gateway

Use the same pre-staged local dependencies as above. Never use real participant credentials. Create a new empty parent for review outside the repository; do not build in a checkout or earlier private workspace. For example, set `WORK` to a fresh absolute output path ending in `/gateway`. In order:

```sh
python3 -I -B prototype-v4/assemble_gateway.py --repo "$SECRET_GIT" --dest "$WORK"
python3 -I -B prototype-v4/build_gateway.py --workspace "$WORK"
```

The first command reconstructs the original sources and applies **only** the listed corrections in `gateway-changes.json`; the resulting whole-tree inventory is `gateway-source.sha256`. The next command checks the three integration packages and builds the native HTTP, MCP, owner-control and synthetic test sealer with release flags. The expected hashes are those actually used in `gateway-delta/prototype-v4/native-gateway/receipts/encrypted-scope.json`, **not** the earlier baseline executable hashes. This is not a claim that native compilers on different platforms produce the same bytes.

With `WORK` ending in `/gateway`, stage **only** the four pinned public V3 QA helper files, four original UI assets and the hash-verified V3 fixture executable. Obtain the fixture by running the original materialized baseline build in a new scratch directory (its README step 4; no real credentials). The SHA-256 must be `86e24ca2dcb55485bb5f3480cee07b7d42992e91d7260d1a22abdb942fa02eae`. `SECRET_OBJECTS` must be the absolute local bare Git database (or exact `.git` directory), not a network URL. Run from the source PR checkout:

```sh
python3 -I -B prototype-v4/review-tools/prepare_fixture.py \
  --workspace "$(dirname "$WORK")" --git-objects "$SECRET_OBJECTS" --fixture "$PINNED_V3_FIXTURE"
sh "$WORK/prototype-v4/preack-final/run_authenticated.sh" \
  "$WORK/http-native" "$WORK/mcp-native" "$WORK/control-native" "$WORK/sealer-native"
```

The helper writes only to that disposable review parent. It refuses to overwrite an existing fixture; use a fresh parent on each attempt. Test result files hold public, synthetic aggregate observations, not actual task messages, state snapshots or signatures.

The actual cold-retry verifier and isolated-run launcher are `$WORK/prototype-v4/preack-final/verify_authenticated.py` and `run_authenticated.sh`. The pre-ACK run holds the child's reply pipe full while observing the independently decoded durable record, then terminates only that subprocess. Recovery, exact replay and the local signed receipt are checked after restart, before any fresh authorization is issued. The separate negative suite uses an independently provisioned wrong workspace, read-only capability, malformed envelope, expired envelope, different task and version mismatch; each refusal preserves state. The post-commit replay tests explicitly verify both expiry and signed revocation refusals. No crypto primitive was redesigned.

## Scope of the evidence

* The gateway stores the task metadata, idempotency row and signed acknowledgement. It does **not** durably store a full encrypted task brief or establish a delivery channel to an external agent. The signed acknowledgement does not certify a task was performed by an outside party.
* The gateway reuses the existing wire/provision cryptography and typed task codec. It is not the older per-direction nonce/correlation journal, a production messaging system, a public relay, or distributed exactly-once execution.
* A new task and its receipt survive the tested **process death**. This is not a power-loss, filesystem-corruption, all-operators-hostile, or distributed rollback guarantee. The run is bounded to a locally observed and locked authorization state. It cannot guarantee learning a concurrent, still-unobserved revocation at another endpoint.
* No providers, public network authority, real participants, funds, Kaspa anchors, change to the node repository, self-merge, or production deployment.

**Base reconciliation:** the recorded V3 and original new-directory build ran at the previous main. The current base added a separate durable-relay directory and refreshed the assignment; every preexisting file except ARCHITECT.json retained its exact Git blob. See `evidence/RECONCILED-LATEST-MAIN.json`. No copying, editing or end-to-end credit for that independently owned relay.
