# Secret native signed-receipt batch laboratory

This is a genuine isolated synthetic-path integration, not a real-world receipt authority or settlement. It uses the exact published and independently rebuilt Ivy PR2 binary (head aa10288afe323b7976c13b4a12cc111e186a80e1, binary SHA b593ed047dc2f5b757601b45ba80ab91bc642cafd5b481e121347a074e592c5d) and the five independently verified public crypto/wire source pins. A fresh native participant run produces its two actual signed encrypted receipts and their correlated result packets. The new Blood program verifies both envelope signatures, authenticated decryption, exact fixture role/task/message correlation, correlated result hash and receipt commitment, and both actual receipt signatures. It creates a private two-leaf batch using the already implemented Blood receipt batch tree, proves both memberships and outputs the public commitment root and aggregate flags only. No raw packet, key, plaintext, salt, or proof published.

The independent Python verifier rechecks the actual prior native V2 captures, private fixture receipt signatures and root computation separately from Blood. Fresh isolated run: 23 actual V2 native calls, two actual receipts, two membership proofs, six separate native receipt batch processes (one positive and five malformed/tampered/duplicate/correlation negatives). Exact independent SHA256 root match. No external connection, active session, real credentials, live Kaspa receipt, wallet, or payment.

For this controlled test only, the batch salt is derived with a test-specific domain from the encrypted receipt's real random salt; the batch namespace is explicit public lab context. Production uses fresh independently sampled private batch salts and an authorized signed receipt issuer; the signed receipt and task quality/authorization remain separate from proof of inclusion. This lab is not connected to the actual UI/MCP task execution routes.

From service/:
```sh
python receipt-wire-lab/stage.py /path/to/reviewed/prototype-v2 receipt-wire-stage
cd receipt-wire-stage
blood check receipt-wire-lab
blood lint receipt-wire-lab
blood build secret.receiptwire.main --release -o ../secret-receipt-wire
cd ..
outer=$(readlink /proc/self/ns/net)
unshare --user --map-root-user --net --pid --fork --kill-child=KILL python receipt-wire-lab/verify_receipts.py ./secret-receipt-wire /path/to/exact-secret-agent-v2 /path/to/reviewed/prototype-v2 "$outer"
```

The stage checks exact PR2 crypto/wire public source hashes and copies the existing receipt package. The test also pins independently reviewed Python reference source. No opaque captured material is required or published. This is the local prerequisite for a later authorized verified Blood Kaspa anchor adapter; no confirmation is claimed.
