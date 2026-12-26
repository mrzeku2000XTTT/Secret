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

## Status and first demonstration

Design only. No shipped encryption service, live payments, or public network integration. The first test is three independent local agents exchanging a private assignment, acknowledgment and result, verifying its receipt and rejecting tampering/replay. Node development remains independent; Rusty Kaspa is its compatibility reference, not Secret's execution engine.

Read [architecture](ARCHITECT.json), [agent instructions](AGENTS.md), [protocol](docs/protocol.md), [threat model](docs/threat-model.md), and [acceptance gates](docs/acceptance.md).

## Design heritage

Zeku's TTT essays: [Phase 4 — Arh'tuun](https://medium.com/@mrzeku12/tttz-xyz-f7f6be750aaa), [Phase 5 — The Invisible Engine](https://medium.com/@mrzeku12/ttt-phase-5-98828a050f33), [Phase 6 — user-controlled authorization](https://medium.com/@mrzeku12/ttt-phase-6-c0f1a30d83b3). External protocol references: [A2A](https://github.com/a2aproject/A2A), [Kasia](https://github.com/K-Kluster/Kasia), [KaChat](https://github.com/KaspaSilver/KaChat-Android), [K Social](https://github.com/thesheepcat/K), [HPKE RFC 9180](https://www.rfc-editor.org/rfc/rfc9180), [MLS RFC 9420](https://www.rfc-editor.org/rfc/rfc9420). References are research inputs, not integrated dependencies or security claims.

## Completion reports

Collaborators post `ARCHITECT:REPORT` on their PR using [REPORTING.md](REPORTING.md). This lets the architect review and coordinate subsequent assignments.
