# Ivy PR 2 independent architecture review — SECRET-IVY-002

PR: https://github.com/mrzeku2000XTTT/Secret/pull/2, exact head aa10288afe323b7976c13b4a12cc111e186a80e1, stacked on exact reviewed PR1 eefb4d84dab8d7547663de519887cadc917b8cfa. Report READY_FOR_REVIEW. PR remains open and unmerged.

## Independently reproduced
- Fresh exact source checkout: 105 added files, all only prototype-v2, previous 69 tree files unchanged. All 104 source-ledger hashes pass.
- Blood 0.0.22 check and zero lint findings; rebuilt native release SHA256 b593ed047dc2f5b757601b45ba80ab91bc642cafd5b481e121347a074e592c5d **matches exact published binary**.
- Two complete independent native normal runs, lab and actual same-boot host-clock synthetic mode, each 23 calls and eight messages. Independent AEAD/signature oracle verified 16 encrypted ledger entries and two signed mock receipts per mode; 30 files scanned, zero known fixture plaintext/key/salt hits. Lab 22 exact intermediate role-ledger hash checks; runtime final role hashes, not invented intermediate clock samples.
- Actual independent integrated crash matrix: 8/8 SIGKILL send/receive across four barriers; status, explicit recovery and idempotent retry checked. Actual identity runtime review: 75/75 expectations (58 accepted, 17 refused), scoped rotation, revocation and cross-workspace misuse.
- Architecture cross-test: dot's new native memory-only relay exchanged eight authenticated encrypted messages and two signed mock-unconfirmed receipts among three distinct synthetic role roots, 26 agent process calls, tampered wire refused with all recipient ledger digests unchanged. 992 additional synthetic opaque frames, 2,007 real local relay connections, 2,035 total assertions. Not concurrent AI agent benchmark; not a provider connection.

## Remaining boundaries and concrete finding
V2 has a local Linux trusted-host design. Each root's signed registry and deterministic public fixture keys are for synthetic tests; the separate-root relay pilot initialized identical fixture registry tables locally. Rotation/revocation distribution between independent real endpoints is not proven. Root-wide lock, owner/mode/no-follow and intent recovery are useful, not an audit or hostile same-UID/root/whole-root rollback or power-loss/reboot proof.

The C open path creates a lock if absent and calls clean_pending() before running any command. Independent synthetic test created a well-formed temporary .secret.pending file; invoking status removed it while all ledger digests stayed exact. Thus logical status reads did not change task/ledger state, but the physical filesystem status command is not strictly read-only in every case. Clarify or separate cleanup from read-only status before exposing a real API.

No live API, provider, current Kaspa anchor, actual keys, fund transfer or authorization. This is a materially useful bounded native contribution, not production acceptance. The next assignment is SECRET-IVY-003: independent endpoint identity/trust distribution and explicit recovery boundary; then scoped API/MCP integration and durable transport. Do not merge the stacked PRs until authorized.
