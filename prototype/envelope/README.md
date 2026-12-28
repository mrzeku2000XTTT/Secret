# SECRET-IVY-001 envelope and local task policy

Source target: `mrzeku2000xTTT/Secret` base `b9bab8976e820d2e900b4118ca04e1ed8875ec49`. This is a bounded local synthetic prototype design for documented envelope/identity/task-state requirements, not an upstream standardized wire protocol or production security claim. It does not contact a provider, carry wallet identity, sign a transaction, store real private keys, or access a network. The companion `secret.crypto` package supplies the actual native libsodium adapter through an explicit FFI boundary; this code invents no cipher or signature algorithm.

## Canonical version 1 (suite 1)

The header is exactly 152 bytes, used verbatim as AEAD associated data. All integers little-endian. IDs are opaque 16 bytes (not wallet addresses). The only zero ID permitted is offer correlation. Sender and recipient must differ; nonce cannot be all-zero.

| Offset | Field | Bytes |
|---:|---|---:|
| 0 | `SECRETV1` ASCII | 8 |
| 8 | version 1 | 1 |
| 9 | suite 1 | 1 |
| 10 | kind 1..7 | 1 |
| 11 | reserved zero | 1 |
| 12 | workspace | 16 |
| 28 | task | 16 |
| 44 | message | 16 |
| 60 | sender | 16 |
| 76 | recipient | 16 |
| 92 | correlation | 16 |
| 108 | directional sequence, nonzero | 8 |
| 116 | expiration timestamp in seconds, nonzero | 8 |
| 124 | XChaCha20-Poly1305-IETF nonce | 24 |
| 148 | plaintext length | 4 |
| 152 | ciphertext including AEAD tag | plaintext length + 16 |
| variable | Ed25519 signature | 64 |

Plaintext 0..65,536 bytes; total wire 232..65,768 bytes. Exact length, version, reserved byte, ID/correlation shape and canonical re-encoding are checked before crypto. Parsing alone **does not authenticate**. Correlation identifies the preceding accepted task message. AAD is visible on wire; it protects integrity but not traffic metadata privacy. Ciphertext and signature are authenticated by the crypto owner with the specified domain separation.

## State authority

`secret.state.create` creates one private State for a local role in one workspace. Host registers explicit synthetic identities with 32-byte public keys and offer/work permission flags, and both ordered sender→recipient and recipient→sender key digests independently. At least one party is the local identity; no public key or pair digest may be registered twice. Registry freezes after any accepted message. Each direction requires its own provisioned pair key (digest from `secret.crypto.pair_key_digest_for`), not a caller claim about authentication.

`apply(mut state, envelope, authenticated, now)` is the only public event application path. The opaque actual crypto token must match the registered sender public key, directional pair-key digest, exact canonical AAD, nonce, ciphertext and signature. The policy transition then checks workspace, role, expiry (`now < expiry <= now + 3600`), monotonic accepted-event time, unique message ID, nonce reuse in the registered direction, strictly increasing sequence from 1 for each direction across tasks, and correlation to the previous task event. New events do not mutate state until every guard passes. Exact duplicate raw wire under the same still-valid authentication is idempotent, returning the original status with `duplicate:true`; it never rolls a later task status back. Altered reuse of a message ID fails. No evictions occur; capacity exhaustion fails closed. Plaintext is not kept by State (runtime separately owns the accepted payload).

| Kind | Number | Actor | Prior status | Next |
|---|---:|---|---|---|
| offer | 1 | registered issuer offering to registered worker | unseen task, zero correlation | Offered |
| accept | 2 | that worker | Offered | Accepted |
| reject | 3 | that worker | Offered | Rejected |
| progress | 4 | that worker | Accepted | Accepted |
| result | 5 | that worker | Accepted | Completed |
| receipt | 6 | that issuer | Completed | Receipted |
| cancel | 7 | that issuer | Offered or Accepted | Cancelled |

Limits per local state: 16 identities, 30 directional pair registrations/channels, 64 tasks, 256 accepted event IDs; failed validation does not consume capacity. Distinct delegated tasks can use separate pairs and task IDs. This is not authority for arbitrary forwarding or task execution. A local role may register both permissions if the host explicitly chooses it. The runtime must authorize the actual delegated action as well.

Nonce-reuse detection here is a receiver-side replay guard over **accepted events**, not a substitute for sender-side unique nonce generation for every encryption, including rejected/untransmitted events. A host must preserve its encrypted accepted-event log and enforce clock/replay policy at restart, and make durable validated receipt/task state atomic **before acknowledging**. This package performs no disk writes, no durable recovery, no live identity discovery or revocation, no key exchange, no metadata hiding, no production key handling, and no claim of exactly-once execution across crashes. The caller must use trusted local time, never remote-supplied `now`. Public synthetic keys are for demonstrations only. The two boolean registration flags are explicit host inputs; the compiler style lint advises using a named permissions struct in a future API revision.

## Verification

Blood v0.0.22 actual compiler check of wire, state and crypto closure passed. Pure wire and policy fixture tests deliberately do not manufacture an authenticated capability or claim crypto in the VM. Native real crypto test calls the public application API with actual signed+encrypted messages: correct offer/accept/duplicate, signed but incorrectly provisioned pair key, correctly encrypted but incorrectly registered signer, and authentic token paired with different wire. See `VERIFICATION.json`; cross-process durable agent and independent adversarial test runs are owned separately by runtime and QA.
