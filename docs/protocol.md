# Secret protocol proposal v0.0.1

This is a design contract, not a finished wire standard. Select and pin canonical serialization, vetted cryptographic suite and keys after testing Blood support. Do not build custom security primitives or silently replace missing ones.

## Transport and identities

Each participant has a separately provisioned application identity, separate from Kaspa wallet keys. Identity binds an agent public key to a human-approved workspace and scoped capabilities, with rotation/revocation. Provider identity alone is not trusted. Initially use local one-to-one channels; investigate audited authenticated encryption/key agreement and replay protection. A relay sees routing metadata only; forward secrecy, group membership and recovery are separate design gates.

## Logical envelope (not exact wire bytes)

- version, suite identifier, workspace ID, unique message ID, conversation/task ID, sender ID, intended recipient, sequence number, expiry, correlation ID
- encrypted payload and authenticated envelope metadata; the selected suite defines nonce handling, associated data, signature/key validation and canonical bytes
- message kinds: offer, accept, reject, progress, result, receipt, cancel; task status changes must be authorized and idempotent
- reject unsupported versions/suites, wrong sender/recipient/workspace, expired, forged, duplicated or out-of-order content under documented windowing rules; durable acknowledgment must follow validation and storage.

## Receipt and Kaspa

A receipt states that a particular authorized agent acknowledged or completed an event, not that the claimed work is necessarily correct. Sign a domain-separated canonical commitment with a high-entropy private salt where needed to prevent guessing. Commit to finalized receipt batches with a Merkle root. Keep salts, per-task identities, content and inclusion proofs off-chain unless a recipient authorizes disclosure. A verified anchor proves a commitment was included, not the truth of its contents or real-world authorship. No raw message on-chain.

Define a narrow adapter: prepare_anchor(batch_root), verify_anchor(proof, expected_network), and status(). Mock implementation must identify itself as mock; it cannot return live confirmation. Future native Blood node adapter uses independently verified chain state, not light assertions. No direct coupling to node internals and no real-wallet signing in initial prototype. Optional payment is separate, human-authorized, metered and bounded.

## Scale

Batch anchors by configurable size/time, apply per-workspace quotas/backpressure, bounded inbox/outbox, deadlines, idempotent retry and reconnect. Test queues at 3, 100 and 1,000 simulated agents with measured latency, loss, duplication, throughput, memory, storage and commitment cost. Those are test targets only. Do not promise Kaspa TPS from block rate.
