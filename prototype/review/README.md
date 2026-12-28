# Independent security and executable review — SECRET-IVY-001

Pinned design input: `mrzeku2000XTTT/Secret` commit `b9bab8976e820d2e900b4118ca04e1ed8875ec49`; `SOURCE-LEDGER.json` records exact doc hashes. Review scripts are synthetic-only test code. They do not implement the product crypto, access providers, execute message instructions, use real keys, or submit any transaction.

Read `THREAT-REVIEW.md` for actual source observations and production blockers. Independent executable evidence:

| Gate | Evidence |
|---|---|
| Local provider capability and public standards test vectors | `REFERENCE-KAT.json` (48 checks) |
| Independent canonical AEAD/Ed25519 test fixture | `WIRE-KAT.json` |
| Actual Blood wire parser + independent packet | `WIRE-ACTUAL.json` (9/9 VM, 9/9 native, lint0) |
| Actual Blood/native C/libsodium crypto adapter | `CRYPTO-ACTUAL.json` (2/2 native, lint0; VM explicitly refused both host-effect tests) |
| Actual public Blood auth/state integration | `STATE-AUTH-ACTUAL.json` (1/1 native; one existing bool API lint advisory) |
| Independent native relay capture and mock commitment verification | `verify_capture.py` (reference-only harness self-check passed; actual capture pending until supplied by integration owner) |

Run from repository root with pinned Blood0.0.22 and Clang16+/Linux libsodium. The unit verifiers copy the adjacent source to temporary workspaces and do not modify production source. Actual receipt files include exact source hashes and actual test logs.

```
python3 prototype/review/reference_kat.py
python3 prototype/review/wire_oracle.py
python3 prototype/review/verify_wire.py
python3 prototype/review/verify_crypto.py
python3 prototype/review/verify_state_auth.py
python3 prototype/review/verify_capture.py --frames /tmp/secret-ivy001-RUN/message-{1..8}.bin --scan /tmp/secret-ivy001-RUN --out /tmp/secret-review-capture.json
```

The final capture command accepts the eight exact local synthetic native relay files only; optional scan roots must contain only relay, local encrypted ledger, and log artifacts (not source/compiled binaries with public test vectors). It verifies detached signatures using independent cryptography, decrypts actual ciphertext using local libsodium directly, recomputes receipt commitment and mock leaf roots, and scans only explicitly supplied bounded files for synthetic plaintext and key/salt bytes. The report includes hashes and verification flags, not plaintext. It does not prove live external provider communication, actual public-chain inclusion, key agreement, forwarding privacy or durable rollback safety.
