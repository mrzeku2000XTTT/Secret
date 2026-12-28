# Secret Ivy-001 cryptographic adapter (local synthetic prototype)

## Implemented and verified

Blood 0.0.22 package secret_crypto, namespace secret.crypto, keeps protocol-domain formatting, length checks, authenticated token creation, and result errors in Blood. A small, native-only C ABI shim delegates the cryptographic operations to system libsodium **1.0.18**. No cipher, MAC, signature, hash, or entropy algorithm is implemented here. The shim uses the exact /lib/x86_64-linux-gnu/libsodium.so.23 path, checks the reported version and successful sodium initialization, requires all expected symbols, bounds inputs, and checks returned output lengths; missing provider/version/symbols fail closed. This pins the demo ABI, not a general production dependency-management policy. The tested library SHA256 is recorded in evidence.json; it is not a runtime integrity attestation. No substitute suite or VM crypto fallback exists.

Suite 1:

* XChaCha20-Poly1305-IETF combined mode: 32-byte directional symmetric key, 24-byte nonce, 16-byte appended authentication tag, maximum 65,536-byte plaintext and AAD.
* Ed25519 detached envelope signature (64 bytes); transcript is literal ASCII domain SECRET-IVY-001-AEAD-SIG-V1, then nonce24, LE64 AAD length, exact AAD bytes, LE64 ciphertext-with-tag length, and exact ciphertext-with-tag bytes. In integrated use AAD must be canonical envelope metadata from secret.wire; the provider does not invent or parse that metadata.
* Signature verification occurs first; only after AEAD decryption succeeds does open issue an opaque Authenticated token. No plaintext is returned by failed open. State transition still requires caller's strict workspace, recipient, peer identity, pair-key, expiry, correlation, nonce and replay checks. Authenticated alone is **not task authorization**.
* Internal pair identity: SHA256 of ASCII SECRET-IVY-001-PAIR-BIND-V1 followed by a 32-byte preprovisioned high-entropy directional pair key. The opaque token accessor lets the policy registry verify that the intended key was actually used. This digest is internal sensitive metadata, not a public fingerprint or log field; it does not make low-entropy keys safe.
* Receipt signature: Ed25519 of ASCII SECRET-IVY-001-RECEIPT-V1, then LE64(32), then exact 32-byte commitment. Distinct from envelope signing. The caller must separately derive and verify a canonical receipt commitment using a private high-entropy salt and the correct accepted data; a valid signature is not standalone proof of an authorized or anchored receipt.
* Dedicated random_nonce (24 bytes) and random_bytes32 (32 bytes) invoke libsodium entropy. Fixed seed/key/nonce values in tests are deliberately public fixture inputs; real keys and nonce uniqueness are not proven by those fixtures.

### API

Dependency: Dep{name:"secret_crypto",allow_ffi:true}; native entrypoints explicitly wire provide {secret.crypto.Sodium} { ... }. FFI functions require needs {Sodium}. Authority to use the service is a trusted local-process capability, not an adversary sandbox.

- fixture_identity(seed:[u8]) -> Result<Identity,Error>, seeded test-only Ed25519 identity; public_key(i), synthetic_secret_key(i) return copies. Do **not** use for real keys.
- seal(key,sk,nonce,aad,plain) -> Result<Sealed,Error>, with public ciphertext and signature.
- open(key,sender_pk,nonce,aad,cipher,sig) -> Result<Authenticated,Error>; sealed fields are private and exposed through exact read accessors plaintext, sender_public_key, nonce, associated_data, ciphertext, signature, pair_key_digest.
- pair_key_digest_for(key) -> Result<Vec<u8>,Error>.
- random_nonce(), random_bytes32(), sign_receipt(sk,commit) -> Result<Vec<u8>,Error>; verify_receipt(pk,commit,sig) -> bool.
- Malformed lengths, provider failure, invalid signatures, and failed authentication return error/false; policy layer may map all failures to an indistinguishable external error.

## Reproduction

Use existing Blood 0.0.22 toolchain and system native provider. From this package:

    blood check .
    blood lint .
    blood test --engine native
    blood test --engine vm

native-tests.log records six actual native tests; lint.log records no findings. vm-tests.log records six explicit host-effects refusals (exit 2), **not** VM successes. Tests cover public known answers, wrong peer/key/nonce/AAD, each ciphertext/signature byte mutation, valid-signature/invalid-AEAD rejection, empty/max/oversize payloads and AAD, distinct receipt domain, exact independent pair-binding digest, and OS-backed random output lengths. A separate reviewer under ../review/CRYPTO-ACTUAL.json independently exercised the native package against exact public draft/RFC data and a Python-generated wire/receipt oracle. These tests do not alone prove complete integrated protocol M2, distributed security or audited production readiness.

### Primary references

- [libsodium XChaCha20-Poly1305 construction and combined API](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction)
- [libsodium Ed25519 public-key signature API](https://doc.libsodium.org/public-key_cryptography/public-key_signatures)
- [libsodium randomness API](https://doc.libsodium.org/generating_random_data)
- [RFC 8032 section 7.1, TEST 1 (Ed25519)](https://datatracker.ietf.org/doc/html/rfc8032#section-7.1)
- [CFRG extended-nonce ChaCha draft-03 Appendix A.3.1 test vector](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#appendix-A.3.1). This is an expired informational **draft**, not an RFC; we use its published known-answer fixture, not claim it is an IETF standard.
- Installed Blood 0.0.22: local blood guide ffi / blood guide effects, native provider and (ptr,size_t) slice ABI.

## Scope and unresolved production security

This prototype uses explicitly synthetic identities and preprovisioned pairwise directional secrets. It performs no application network, external provider, Kaspa, wallet, private key import, production data or anchor operations. No forward secrecy, key agreement, rotation, recovery, durable nonce allocation, production secure storage, or transport metadata privacy has been implemented by this adapter. Correct nonce/replay discipline and key-to-workspace provisioning are indispensable at the protocol layer. Ordinary Blood Vec allocations and returned test-key copies are not locked memory or guaranteed zeroized. The C shim clears failed decrypt buffers but does not establish end-to-end secret lifetime or memory confidentiality. Dynamic load checks a path/version, not OS trust, process tampering, loader injection, or audited supply chain. Blood and this integration are not security-audited. Production use requires an audited/reviewed provider and key lifecycle, protocol/security review, protected key storage, isolation, rotation/revocation, and pre-production interoperability tests. Unsupported platform/provider must fail closed, never use a homegrown cryptographic replacement.
