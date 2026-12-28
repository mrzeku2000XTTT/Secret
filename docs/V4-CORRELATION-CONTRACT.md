# Public V4 correlation and epoch contract

This is a read-only integration contract for SECRET-GROK-001. It does not implement message delivery, change a server, or grant authority. SECRET-IVY-005 is not completed here. The restricted V5 fixture is not retried.

## Owners that already exist

The public V4 task ledger is the merged prototype from pull request 6, head `38eba4625123640d5cbceba8613a92ee3fce12f6`, merge `17fb5e91e51c5270895f8c58f06e1f5f67bbebdd`. `ARCHITECT.json` records `verified_prototype_v4.wire_correlation_gate` as false, `recipient_delivery` as false, and `production_authority` as false. The boundary is `prototype-v4/evidence/RUNTIME-BOUNDARY.md`: the gateway commits one local task effect and a signed receipt using an expected task version and typed prior digests. It does not carry the V3 directional pair, epoch, nonce, or message correlation.

The epoch observation owner is `service/durable-relay/`. `secret.relay_epoch_plan.main` records synthetic snapshot witnesses only. `ARCHITECT.json` `relay_epoch_proposal.actual_epoch_switch` is false. The reviewed planner binary is `e95011653b4b912f4cb8bbfb3b62d791539e8526d393c43ec7656dd5b48f4f2a`. The unchanged SRL2 relay binary is `6fb784d5157aa8f2e24bae61779221924a8d0629c935ab3bb5bcff5868456cce`. A plan is not an epoch switch and not task authority.

The transport ack review is `service/relay-ack-review/README.md`. A public hash acknowledgement is not recipient authority. `service/relay-auth-ack-lab/` and `service/relay-auth-ack-pipe/` stay synthetic and do not write a task record.

## Missing authenticated flow

`docs/reviews/ivy-pr6/review-pr6.md` already states the missing flow. A later Ivy assignment may bind pair, generation, epoch, directional nonce uniqueness, exact message correlation, and sequence to the same atomic task effect and receipt that the V4 gateway already commits. The staged relay remains opaque local storage. Its synthetic acknowledgement must not authorize completion.

That future change has to prove wrong correlation, the wrong peer, a reused nonce, an old epoch, a stale sequence, one valid multi-message flow, and exact restart retries. A refusal leaves the effect and receipt unchanged. It keeps the current signed scope and revocation checks. It does not add a second ledger, a second cryptosystem, a default route, or a production service.

## What this branch does not do

No new backend, package, or activation flag is added. No restricted fixture is loaded. No credential, provider, inventory, or task effect is granted. Status stays `messageDelivery` false and `authenticatedAgents` false.
