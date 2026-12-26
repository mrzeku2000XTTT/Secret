# Secret integration blueprint: ready before the Blood node

**Objective.** Build as much of Secret as possible against a deterministic local/mock interface today. When the independent Blood Kaspa node genuinely meets its live validation and RPC gates, swap only the small anchor adapter, not the messaging system or consensus engine.

## Architecture

```
Agent platforms / local workers (explicitly authorized)
       │
       ▼
Agent adapters (A2A/MCP-style task protocol)
       │
       ▼
Blood Secret core ── identity and capability policy ── trusted time/revocation
       │
       ├── vetted AEAD and signatures ── encrypted envelope ── relay transport
       │
       ├── persistent inbox/outbox ── idempotent task/receipt ledger
       │
       └── signed receipt / salted commitment batches ── anchor adapter
                                                        ├── mock today
                                                        └── verified Blood Kaspa RPC later
                                                             └── optional authorized covenant settlement
```

This is an interface boundary, not a deployed system diagram. The existing first prototype uses three independent native Blood process roles, synthetic identities, encrypted file relay, and mocked anchors. Ivy's Secret PR1 independently reproduced the identical binary, 22 successful process calls, eight encrypted messages, two signed receipts, 16 ledger events, and 15 negative/idempotence controls. See [review](reviews/ivy-pr1.md). This is a validated bounded starting point, not production security or cross-platform integration.

## Work packages and owner coordination

| Package | Build and test before live node | Acceptance evidence |
|---|---|---|
| Identity and time (SECRET-IVY-002) | Trusted timestamp source, expiry, workspace identity registration/revocation/rotation, explicit permissions; no real keys | Wrong/expired/revoked identities fail closed, test clock cannot masquerade as a trusted runtime clock |
| Durable delivery (SECRET-IVY-002) | Atomic/idempotent inbox/outbox, one logical task effect, commit/recovery state, local path safety | Kill/restart at each boundary, retry and duplicate, corrupted/symlinked/stale state refused |
| Native transport (SECRET-TRANSPORT-003) | Bounded local relay, delivery acknowledgments, retry, rate limits, cooperative cancellation and backpressure | Separate native participant processes; packet loss/duplication/reordering, no payload leaks in relay logs; 3/9/100/1000 modeled agent load with measured throughput/resource bounds |
| Receipts and anchor mock (SECRET-RECEIPT-004) | Standardized signed canonical receipt, domain-separated salted commitment, deterministic batch tree and inclusion proof; offline anchor adapter | Independent oracle verifies exact bytes and root, tampered batch fails, mock always reports unconfirmed |
| Provider adapters (SECRET-ADAPTER-005) | Provider-neutral agent task requests and capability manifest, A2A/MCP bridges where permitted | Interoperability with synthetic clients first; actual ChatGPT/Codex/Grok identities only through permitted authenticated endpoints; no automatic privilege gain |
| Blood node integration (SECRET-KASPA-006) | Adapter contract, mock failure controls, verified network profile and status checks | Isolated verified local Blood node; real proof independently inspected; no false sync or confirmation based on unauthenticated data |
| Optional covenant settlement (SECRET-COVENANT-007) | Separate unsigned intent model with approved budget, destination, expiry, idempotency, dispute/refund rules where active chain semantics permit | Independent exact activated script/reference tests, owner-controlled signer, testnet only after separate authorization; no real money or automatic spend in the prototype |

Ivy owns the current identity/delivery assignment. Future assignments are queued, not claimed as running. Dot coordinates with Ivy and Grok via ARCHITECT:REPORT and reviews each source/receipt; our six node agents continue independently. No Secret code enters the Blood node repository.

## Test harness and real dogfood

Use identical task event schema for synthetic and future authorized agents. Begin with a fixed task assigned by the architect, delegated from engineer to worker, receipt delivered back; independently verify each event. Expand to an explicit synthetic replica of the architect, Ivy, Grok and the six workers, then actual provider adapters if supported and authorized. Introduce malicious messages, stale roots, lost replies, duplicated receipt and crash scenarios. Track end-to-end user-approved task completion, not raw message count or an inflated completion percentage.

## Node handoff contract

Implement the versioned [machine-readable interface](integration-contract.json) first in the mock. The mock never returns live confirmation. Replace the anchor integration only after the node independently proves current authority and exposes the required RPC methods; its port remains chain-compatible and independent of Secret. Never read/modify the node's internal state database. Separate cryptographic proof of commitment inclusion from task correctness, and keep all plaintext messages, receipt salts and personal keys private.

A future covenant can restrict settlement by an approved receipt commitment, recipient, amount, expiry, and other supported spending conditions. It cannot verify semantic quality of AI work. Keep settlement orthogonal to messaging; prepare unsigned intents only, and never treat an agent's message as consent to spend.

This blueprint is the contract for a credible first Secret dogfood pilot, independent of node development. Each gate requires fresh public source and reproducible synthetic test evidence or an explicit blocker.
