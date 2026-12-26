# SECRET-IVY-001 — bounded local prototype

This work is separate from BLOOD-KASPA. Initial design commit b9bab8976e820d2e900b4118ca04e1ed8875ec49; review base ea48ca85818509d018b0f11f505b80c67cfbd345 adds the dogfood pilot without changing prototype ownership. It is an engineering prototype, not a production security service or a live Kaspa application.

## Scope

- Blood-native canonical envelope, identity/authorization checks and local message state machine.
- An explicitly selected, available reviewed cryptographic implementation through a narrow native adapter. Unsupported runtime or unavailable provider must fail closed.
- Independent synthetic identities and preprovisioned local keys in test-only memory/workspaces; no real keys, seed phrases, task data or production provider credentials.
- Three separate local agent processes exchanging a fixed benign synthetic task, acknowledgment and result. Message payloads are treated as data, not executable instructions.
- Receipt commitment/signature verification; the mocked Kaspa adapter only prepares/verifies offline commitments and never returns live confirmation.
- Negative controls, independent known-answer and process tests, measured limited local benchmark.

## Boundaries

No live provider adapters, public peer traffic, wallet signing, funds, mainnet or coupling to the node. Production key lifecycle, key agreement, forward secrecy, encrypted durable state, cross-provider authorization and security assessment remain independently reviewed future work. Passing tests does not establish production readiness or prove that a received result is true. Test-only secrets must not be committed; public standard vectors may be used when clearly marked. The project architect reviews the implementation before any merge.

## Build and reproduce (Linux isolated synthetic pilot)

Requires Blood 0.0.22 (observed compiler build #22a8a91f), Clang 19.1.7, system libsodium 1.0.18 at the documented ABI path, Python 3 and the independent verifier dependencies described in review/README.md. Missing crypto host effects or provider must refuse. No external services are required. Use a local test environment, not real task data.

From this directory:

```sh
blood check agent
blood lint agent
blood build secret.agent.main --release -o /tmp/secret-agent
bash qa/run-local.sh /tmp/secret-agent
```

The positive harness creates a private 0700 temporary workspace, uses a no-network Linux namespace, and retains **synthetic** relay/ledger/log artifacts locally for inspection. The command prints the directory for the independent capture verifier. Do not commit that directory. The command defers cleanup so a reviewer can inspect it. From repository root, use the commands in review/README.md for independent known-answer, crypto, wire, state and captured receipt checks. The VM is intentionally not a crypto execution backend.

### Native local topology

Three separate process roles: sender offers a parent task, recipient accepts and delegates a child, worker returns the deterministic digest of an approved synthetic workload, then recipient and sender independently acknowledge results with signed, salted receipts. Eight encrypted wire files cover both directions. Each invocation reopens its role's encrypted ledger, authenticates past messages, checks role/correlation/sequence/expiry, and updates only allowed state. An exact duplicate is idempotent; a changed duplicate refuses. The local state persists wire bytes and a corruption-detection digest, not plaintext. The mock anchor only prepares an offline leaf and always returns unconfirmed. SHA256 receipt and ledger digests are built using the Blood standard-library operation and independently compared; native authenticated encryption and Ed25519 are provided by libsodium, not custom algorithms.

## Verified results

- Crypto: six actual native tests, two additional independent native tests; 48 independent provider checks. Six direct VM host-effect tests refused rather than selecting a substitute.
- Envelope and state: 15 pure VM and 16 native tests, plus independent wire parser (9 VM and 9 native) and public auth/state (1 native). One positional-boolean lint advisory; no lint errors. Counts overlap by scope and must not be added into a project completion percentage.
- Agent: complete native release, check and lint clean. 22 independent process invocations in a network-disabled namespace exited zero (three init, eight send, eight receive, three status); eight encrypted packets, 16 total authenticated ledger records. Each of the two tasks reached Receipted.
- Independent capture: eight detached signatures and AEAD payloads independently checked; two salted receipt commitments/signatures and mock roots recomputed; all 16 persisted entries matched the corresponding relay bytes. Scan of 12 capture files found zero known synthetic task/key/salt bytes. No live anchor.
- Cold reopening and clock-refusal controls: six checks; the original 12 capture files remained byte-identical.
- Native process negative/idempotence suite: 15/15 checks (13 rejection, two exact duplicate controls), unchanged files on denial/duplicate. The separate three-run sequential local benchmark measured 94.742, 84.565 and 85.116 ms, median 85.116 ms for 22 commands and eight encrypted messages. Reproduce with `python3 qa/negative-local.py /tmp/secret-agent`. Not a concurrent scalability benchmark.

See ASSIGNMENT.json; crypto/evidence.json; envelope/VERIFICATION.json; review/CAPTURE-ACTUAL.json; qa/POSITIVE-NATIVE.json and the remaining QA receipts. No source or test count is a percentage of the complete Secret project.

### Explicit limitations

This is a candidate for M1/M2 local review, not M3/M4/M5/M6 acceptance. There are no real platform adapters, dynamic key lifecycle, production credentials, real agent identities, hostile rollback or multiprocess concurrent-writer guarantee. The synthetic CLI uses an explicitly supplied test clock: a fresh identity accepts a valid packet within its supplied expiry window even if the caller supplies an earlier value (observed); it rejects premature time only against existing event history. A trusted production clock and dynamic revocation are not implemented. The demo's caller is responsible for creating a private directory and imposing isolation: the CLI validates the path shape and directory type, not ownership/mode. Visible metadata includes routing, IDs, timing, nonce and lengths; all participants and keys in this fixture are synthetic and publicly reproducible. A signed receipt represents the agreed local protocol event, not proof of truth, quality or on-chain settlement. The fixed mock leaf is not a complete Merkle batching/inclusion implementation. Review, independent security assessment, true key provisioning/rotation/revocation, production storage, rate limits, high-load replay, external adapter permission and separately verified Kaspa integration remain required.
