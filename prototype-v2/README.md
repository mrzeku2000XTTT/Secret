# SECRET-IVY-002 — local identity, trusted time and durable delivery

This is a separate bounded **native Blood** prototype extending reviewed Secret PR #1 at eefb4d84dab8d7547663de519887cadc917b8cfa. It preserves the original reviewed synthetic implementation in the existing prototype directory; this versioned workspace includes unchanged source dependencies to reproduce the exact new executable. Architect design base: 155ee5918dcbaf4841bb578e743608e113a7e09a (latest main may advance independently). No code goes into BLOOD-KASPA, no frontend or live service is deployed. No real credentials, provider connections, wallet or funds.

## New components

- `clock/`: opaque host runtime sample and checked tick, distinct deterministic lab types. Linux host clock via narrow POSIX adapter: same-boot realtime bracketed by BOOTTIME, boot-origin binding, 2-second prior and origin skew limits. Reboot or significant drift refuses; no automatic re-anchor. OS trust is assumed, not independently authenticated network time. Protocol envelope lifetime is at most one hour; local generated messages expire in five minutes.
- `identity/`: canonical complete signed workspace registry, previous pin/revision, monotone generation, terminal revocation, no reused key or directional pair digest, exact workspace/scopes/recipient/clock and authenticated envelope binding. Distinct historical replay-only token can reconstruct prior journal events but does not authorize new delivery. The real native crypto provider is the reviewed first prototype's libsodium adapter. Fixture keys and admin identity are deliberately public and deterministic. No actual privileged production admin access.
- `durable/`: root-wide exclusive nonblocking POSIX lock; owner/private mode checks, nofollow anchored regular files, single hardlink, exact CAS, atomic replacement/rename with fsync and exact readback. Encrypted event journal and immutable relay publication. System-specific Linux bounded local design, not audited production secure storage or power-loss proof.
- `agent-v2/`: actual three-role native runtime in explicit lab or host-clock mode. A workspace trust file binds the hashes of the three role journals, plus a pending old/new role digest intent. On crash, status only reads, and explicit fresh-clock synthetic admin recover resolves only exactly validated old/new state. It never reexecutes a task or republishes a message on recovery. Retry uses the exact persisted encrypted packet and creates one logical effect. The whole-workspace hostile rollback problem remains unproven.
- `envelope/state/state_v2_authority.blood`: additive typed live/replay bridge over the original policy; old V1 source untouched apart from the separate V2 workspace's manifest. Future production /v1/MCP adapter must enforce independently authorized, real key provisioning and the same checked policy boundary; none exists yet.

## Build and reproduce

Linux, Blood 0.0.22 compiler #22a8a91f, Clang19 and libsodium1.0.18. Use isolated no-network test namespace and only test identities.

```sh
blood check agent-v2
blood lint agent-v2
blood build secret.agent_v2.main --release -o /tmp/secret-agent-v2
bash qa-v2/run-positive.sh /tmp/secret-agent-v2 lab
bash qa-v2/run-positive.sh /tmp/secret-agent-v2 runtime
```

Each harness creates a private 0700 synthetic root, retains artifacts locally for independent inspection. Do not publish actual relay, ledger or log files. Runtime mode takes no clock argument. Explicit CLI examples, using synthetic root:
- `--synthetic-local-v2-lab ROOT admin trust-init - 1000`
- `--synthetic-local-v2-lab ROOT sender init - 1000`
- `--synthetic-local-v2-lab ROOT sender send 1 1002`
- `--synthetic-local-v2-lab ROOT recipient receive 1 1003`
- `--synthetic-local-v2-lab ROOT admin rotate recipient 1010` (only synthetic fixture rules; no scope expansion)
- `--synthetic-local-v2-lab ROOT admin recover - 1010` (fresh checked time, explicit bookkeeping; status is read-only)
- Runtime form `--synthetic-local-v2-runtime ROOT ROLE ACTION SLOT` has no caller timestamp or lab crash holds.

## Verified results on corrected shared native release

Executable SHA256 **b593ed047dc2f5b757601b45ba80ab91bc642cafd5b481e121347a074e592c5d**, source check and lint0. The preliminary release d19ed926… was superseded after real pending-decoder failure. The exact next-digest slice was corrected; the retained failed-state clone was independently recovered using the corrected release. Earlier normal runs were not counted as crash proof.

| Scope | Observed result |
|---|---|
| Clock | Native12/12, VM11/11 plus native-host effect explicitly refused by VM; independent64 host samples and six boundary refusals. |
| Identity | Native6/6, seven external compiler refusals, independent canonical Ed25519/SHA256 vectors for three signed revisions; VM6 unsupported host-effect refusals. |
| Durable policy and POSIX component | VM3/3/native3/3; 17 actual native groups and one foreign-UID test skipped due to sandbox capability. Five real SIGKILL cases (one native journal-before-relay; four test-only same C bridge fsync/rename/readback boundaries). |
| Corrected normal integrated pilot | 23/23 process calls in each explicit clock mode (46 total); eight encrypted messages, 16 matching events, two mock-unconfirmed signed receipts per run. |
| Corrected aggregate recovery | Independent eight actual send/receive process kills across four commit barriers; exact pending old/new states, lock refusal, read-only status, explicit recovery and duplicate-safe retry. |
| Corrected clock/rollback review | 40 recorded outcomes across 129 separate native calls, including exact retained failed-state regression, stale role/foreign role, mode, boot/clock and revoked packet refusals. |
| Corrected integrated identity | 75/75 process expectations (58 success,17 expected refusal); actual rotation and revocation, previous history readable while stale old delivery refused, admin-signed malicious scope expansion and actual valid cross-workspace encrypted packet refuse unchanged. |
| Independent corrected capture | Both modes independently verified all eight AEAD/signatures, 16 scoped ledger records, two receipts, three role digests and 23 logical output records per run; scan of 15 files/mode found zero known synthetic plaintext/key/salt bytes. Lab exact 22 prefix images; runtime exact final role hashes, no fabrication of intermediate clock samples. |

These test scopes overlap; do not sum them into a percentage or claim full M2/M3/production acceptance. Actual host clock mode still uses synthetic identities, not production credentials. No external API, MCP negotiation, live Kaspa anchor, real task content or funds. Actual mock anchor remains unconfirmed. Foreign-UID ownership negative could not be executed in the sandbox. No real reboot/host time modification, adversarial whole-workspace rollback, power-loss durability, production key lifecycle, large load, security audit or real external clients. Malicious same-UID or root remains outside the local trusted-host boundary.

See `qa-v2/BUILD-NATIVE.json`, `qa-v2/POSITIVE-NATIVE.json`, `clock/`, `identity/`, `durable/` and `review-v2/` for reproducible commands and sanitized exact receipts. This is a security/delivery candidate for the architect's independent review, not deployment.
