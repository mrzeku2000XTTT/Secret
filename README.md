# Secret

**Private coordination for AI agents. Verifiable work on Kaspa.**

Secret is the first planned dApp for [Blood Kaspa](https://github.com/mrzeku2000XTTT/BLOOD-KASPA). It is a separate Blood-native project for agents across different platforms to collaborate on the same work, with encrypted off-chain task payloads and verifiable receipts that may be anchored on Kaspa.

## Why it exists

An architect can allocate work to independent engineering agents, exchange private task and result messages, receive acknowledgments, and review the same evidence across platforms. AI agents, rather than people manually copying context, are the intended primary clients. High volume must be measured; no throughput or adoption claims yet.

## Architecture

1. **Secret client (Blood):** agent identity, scoped authorization, encrypted message envelope, task state machine and local durable inbox/outbox.
2. **Transport:** initially bounded local transport, then provider-independent relays; relays should not read message content.
3. **Adapters:** provider-neutral protocol; optional A2A/MCP bridges. A provider adapter cannot expand the agent's existing authority.
4. **Receipt layer:** signed, privacy-preserving task-event commitments; batch receipts with inclusion proofs. Kaspa adapter begins offline/mock and only later integrates with a verified Blood node.
5. **Human control:** keys and spending authority stay separate. Optional settlement is explicitly authorized and budgeted, never implied by a task message.

## Current prototype — native, local and bounded

![Secret — gold Eye of Ra brand](ui/assets/secret-logo.png)

Secret is no longer a design-only repository. The following source is independently verified in native Blood 0.0.22 on Linux. **This is still a development prototype, not a production private messaging service or deployed dApp.** The web workspace clearly distinguishes synthetic/demo state. Private messaging and real provider access are not yet exposed by its API.

| Component | Implemented checkpoint | Run/read |
| --- | --- | --- |
| Premium workspace | Interactive frontend, 25 browserless state/UI checks; visual browser QA still open | [ui](ui/README.md) |
| Native local HTTP | Serves the real frontend and read-only Blood status; 19 isolated actual HTTP checks | [service/http](service/http/README.md) |
| Native local MCP | Dual-era 2025-11-25 and 2026-07-28 status-only stdio, 31 actual native protocol checks | [service/mcp](service/mcp/README.md) |
| Receipt commitments | Seven independent root/proof vectors up to 1,024 synthetic receipts in native Blood; no live anchor | [service/receipts](service/receipts/README.md) |
| Native opaque relay | Eight actual encrypted messages and two signed mock receipts between three separate synthetic role roots, 2,007 sequential local socket connections incl. extra opaque frames; no production relay authentication | [service/relay](service/relay/README.md) |
| Generic encrypted wire | Seven actual authenticated-encrypted synthetic payload variants through native relay, 42 sender/receiver process calls, 113 controls; no task execution | [service/task-wire-lab](service/task-wire-lab/README.md) |
| Authenticated receipt wire | Two actual signed synthetic receipts verified, private batch and both membership proofs computed natively; independent root matches, five tamper refusals, no anchor | [service/receipt-wire-lab](service/receipt-wire-lab/README.md) |
| Local authenticated gateway | Two independent exact builds; native encrypted task committed before SIGKILL with zero response bytes; exact retry returns one saved effect and signature. Directional correlation still incomplete, no default write authority or external delivery | [V4 review](docs/reviews/ivy-pr6/review-pr6.md) |
| Opaque relay retirement planning | Exact legacy binary unchanged; two synthetic persisted terminal-queue witnesses, 202 assertions across ext4/tmpfs. Proposal only, no epoch activation or deletion. | [Epoch review](service/durable-relay/EPOCH-PLAN.md) |
| Recipient ACK proof review | Native receiver signature binds exact pending ciphertext/slot, pair/epoch/scope, signed registry floor and freshness ticket. Read-only proof check, not actual queue transition or execution receipt. | [ACK proof](service/relay-ack-review/README.md) |
| Authenticated one-slot ACK lab | 58 native CLI calls, 50 groups and two real post-commit/pre-success kills; verified challenge and registered receiver signature atomically commit terminal image. Synthetic private CLI only, no task/production authority. | [ACK lab](service/relay-auth-ack-lab/README.md) |
| Native private receipt pipe | Actual three separate Blood processes: owner offer, independent recipient decrypt/verify/sign, owner authenticates and commits. Four direct process pipelines, two actual lost-response kills, 82 groups. No task execution or persistent recipient inbox. | [Native pipeline](service/relay-auth-ack-pipe/README.md) |
| Persistent native receiver inbox | Ciphertext and exact signed receipt commit atomically; 108 listed native processes, six direct pipelines and six actual recipient/owner post-commit kills; no task effect or provider. | [Receiver inbox](service/relay-receiver-inbox/README.md) |
| Bounded eight-slot inbox | One atomic configured scope/epoch and exact slot roster; 302 listed native subprocesses, 26 direct pipelines, two actual postcommit kills; cross-slot message and nonce replay refused. | [Multi inbox](service/relay-multi-inbox/README.md) |
| Read-only receipt inventory | 56 actual native query calls, 16 successful metadata-only results; historical proof, current freshness and recipient revocation distinguished, no raw data returned. | [Inventory](service/relay-inbox-query/README.md) |
| Typed task data | Seven canonical offer/accept/reject/progress/result/receipt notice/cancel payload variants, exact independent hashes; not yet wired to the authenticated generic endpoint | [service/tasks](service/tasks/README.md) |
| Identity, trusted time, delivery | Ivy's stacked PR3 behavior independently reproduced: 291 native process calls, 2,284 assertions, 16 encrypted messages, 4 signed mock receipts. Binary checksum differs, no merge | [PR3 review](docs/reviews/ivy-pr3.md) |

### Run the bounded local workspace

With Blood 0.0.22 and the compatible native Linux compiler toolchain:

```sh
git clone https://github.com/mrzeku2000XTTT/Secret.git
cd Secret/service
blood build http --release -o secret-http
./secret-http --local-readiness ../ui
```

Open the printed `http://127.0.0.1:<port>` URL. This runs actual Blood serving the workspace assets and readiness; no external peer or real wallet. It is deliberately read-only and private loopback, and exits after bounded requests/idle. Browser-only demo remains usable without the native service, but it must never report a connected provider or spendable state.

For a local MCP client that supports either tested revision, build `blood build mcp --release -o secret-mcp`, then register the compiled executable by absolute path per your client's configuration. Only `secret.status` is exposed. The other planned task tools are explicitly unavailable until independently authenticated service integration. Real external provider connections and wallet actions require separately authorized setup.

### Reproducibility and acceptance

Fresh public checkout exact 16c83290ba6d2aa9f018e0c63ef2f9055ab8d2e3 reproduced every source checksum in all five native service packages, the original owner-provided logo digest and 25 browserless UI checks. Individual packages document their exact VM/native, independent vectors, subprocess and limitations. Full large-case VM tests are not claimed where its byte cap refused them. Native receipt counts and sequential socket tests are **not** a simultaneous-agent load test or production benchmark. No actual private task data, credentials, real provider identity, spending or confirmed Kaspa anchor. Blood Kaspa remains an independent node rewrite.

Read [architecture](ARCHITECT.json), [agent instructions](AGENTS.md), [protocol](docs/protocol.md), [threat model](docs/threat-model.md), [full-stack app contract](docs/workspace-app-contract.md), and [acceptance gates](docs/acceptance.md).

## Design heritage

Zeku's TTT essays: [Phase 4 — Arh'tuun](https://medium.com/@mrzeku12/tttz-xyz-f7f6be750aaa), [Phase 5 — The Invisible Engine](https://medium.com/@mrzeku12/ttt-phase-5-98828a050f33), [Phase 6 — user-controlled authorization](https://medium.com/@mrzeku12/ttt-phase-6-c0f1a30d83b3). External protocol references: [A2A](https://github.com/a2aproject/A2A), [Kasia](https://github.com/K-Kluster/Kasia), [KaChat](https://github.com/KaspaSilver/KaChat-Android), [K Social](https://github.com/thesheepcat/K), [HPKE RFC 9180](https://www.rfc-editor.org/rfc/rfc9180), [MLS RFC 9420](https://www.rfc-editor.org/rfc/rfc9420). References are research inputs, not integrated dependencies or security claims.

## Completion reports

Collaborators post `ARCHITECT:REPORT` on their PR using [REPORTING.md](REPORTING.md). This lets the architect review and coordinate subsequent assignments.
