# Secret — read-only receiver ACK proof review

This synthetic proof of concept complements the separate SRL2 durable relay and the reviewed PR6 local task gateway. It deliberately does **not** modify the default SRL2 service, Ivy's endpoint lineage or secure task-effect store, or integrate an ACK transition. Existing SRL2's hash-only acknowledgment is still intentionally an unauthenticated loopback lab. This candidate demonstrates the verifier needed before adopting a separate authenticated receiver proof. No real providers, secrets, task execution, public network, wallet or funds.

## Contract

The adapter receives a **pre-pinned public receiver anchor**, exact observed signed registry chain and locally required revision/pin, owner-signed V3 freshness ticket, separately known pending challenge, checked LabTick or RuntimeTick, and a read-only original SRL2 Queue. The caller must obtain those public anchors, required floor, checked time and expected scope/epoch from a verified trusted local boundary, not from an unauthenticated route or caller claim. This candidate does not supply that trusted boundary or a durable epoch admission service.

The existing PR6 V3 registry API restores the exact required signed lineage and independently verifies the receiver's owner-signed ticket, pending challenge, expiry and exact registry revision/pin. Review looks up the actual current registered sender, receiver, and directional pair generation. The queue must hold a pending exact canonical encrypted envelope for the pinned workspace and receiver; unknown/ACKed slots, malformed records, revoked or missing participants, wrong pair generations, expired ticket or wire and wrong floor refuse. The relay reads neither plaintext nor a receiver private key.

The new deterministic receiver receipt context binds the original opaque bytes (SHA256), slot, expected opaque transport scope and candidate epoch, workspace, admin/genesis, sender and receiver public keys and generations, task/message/correlation/sequence/kind/expiry, exact signed registry revision/pin, exact signed freshness-ticket hash, independently expected challenge and ticket expiry. Lab/runtime have distinct mode bytes. Its SHA256 commitment is verified using the existing reviewed V3 Ed25519 receipt-domain verifier. No cryptographic primitive changes. The one-shot verify_observed_lab and verify_observed_runtime recompute the observation using the supplied checked time every call; no cached detached receipt result is exposed as authority. The endpoint must obtain a fresh checked runtime tick and current local floor through its separate authenticated path.

A valid signature says the registered receiver signed that precise **opaque transport observation** under the supplied trusted anchors and observed ticket. It does not establish decryption, actual delivery/remote execution, complete V3 nonce/correlation ordering, current globally observed revocation or an on-chain receipt. The receiver could sign bytes it did not independently verify. In the native test a distinct synthetic receiver actually opens/authenticates the sender's V3 ciphertext before signing; that is a test of intended layering, not a rule the relay can prove. No adapter call changes the queue, acknowledges a slot, opens any root, touches task state, or unlocks an epoch. The existing relay runtime is not linked to this candidate.

For future integration, atomic durable receiver-ACK transition must store the exact verified recipient proof and terminal marker together, re-evaluate current auth/floor/epoch at that commit boundary, and reject stale/duplicate or wrong-peer tickets without granting task execution. Do not treat a signature on a caller-supplied trust root as authorization, or a bare digest match as authenticated delivery. Ivy's authorized ordered-channel and effect path owns that upstream boundary.

## Reproduce

Use Linux Blood 0.0.22, local native LLVM/C tools, existing system libsodium and Python 3. Independently reconstruct the exact reviewed PR6 public gateway inputs using prototype-v4/assemble_gateway.py. This adapter's stage script verifies the exact PR6 gateway-source.sha256 SHA256 and all 18 reviewed dependency source files, and original SRL2 queue.blood digest. It copies those source files only to a new scratch workspace, not private runtime roots, raw ciphertext, keys, binaries or provider credentials. No duplicate dependencies are checked into this candidate and no network is used. Keep the original SRL2 package and the reviewed IVY identity modules unchanged.

    sha256sum -c SOURCE-SHA256.txt
    python3 -I -B canonical_vector.py
    python3 -I -B stage.py \
      --gateway /path/to/exact/assembled/PR6 \
      --gateway-manifest /path/to/exact/PR6/prototype-v4/gateway-source.sha256 \
      --queue /path/to/reviewed/service/durable-relay/queue.blood \
      --dest /private/fresh-ack-review-workspace
    cd /private/fresh-ack-review-workspace
    blood --db /private/distinct-compiler-db check ack-review
    blood --db /private/distinct-compiler-db lint ack-review
    blood --db /private/distinct-compiler-db test ack-review --engine vm -k "canonical receiver observation"
    blood --db /private/distinct-compiler-db test ack-review --engine native --release

Run all compilation and tests in an isolated network namespace. The native test credentials are generated ephemerally by original V3 fixture primitives, never persisted or exported. The VM canonical-only test checks an independent Python 478-byte public tuple SHA256 vector. Native groups also check real Ed25519 and XChaCha, real registry and freshness signatures, expected slot and scope/epoch matching, public receipt proof on a reopened exact queue image, separate actual runtime observation (fresh native clock sample), revoked/new or stale floor, wrong ticket/challenge/scope/peer and signature controls, different ciphertext, expired wire/ticket, and the signature from a different registered endpoint. Lab/runtime signatures cannot substitute for one another. A receipt verification never grants a successful queue ACK.

Native checks are local synthetic proof of concept, not an integrated daemon demo. No real provider, task authority, actual encrypted data from a user, funds, or deployment. See aggregate VERIFICATION.json.

