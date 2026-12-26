# Secret private receipt commitment batch v1

Pure Blood bounded SHA-256 tree over private **supplied** receipt commitments, 64-byte signature fields and fresh 32-byte salt, maximum 1,024 leaves. The commitment fields must originate from the independently authenticated receipt service; this module does *not* check signatures or task correctness. Synthetic fixtures use arbitrary signature-shaped bytes. The caller must supply cryptographically random private salts/domain ID using the vetted identity layer, never reuse them or publish them. This module never generates keys or sends anything to Kaspa.

- Leaf: SHA256(ASCII SECRET_BATCH_LEAF_V1 || domain_id[32] || commitment[32] || signature[64] || salt[32]).
- Pair: SHA256(ASCII SECRET_BATCH_NODE_V1 || left[32] || right[32]), carrying the unpaired last node unchanged.
- Root: SHA256(ASCII SECRET_BATCH_ROOT_V1 || domain_id[32] || little-endian u64 leaf count || top[32]).
- Proof carries exact private count/index and only necessary siblings. Direction and absent-odd sibling are inferred from count/index; extra or missing siblings, wrong count, order, domain, salt, signature-shaped bytes or root fail verification. Duplicate receipt commitments and salts are refused; zero placeholder fields are refused.
- Proof verifies only mathematical membership. A future verified Blood Kaspa adapter may anchor the public root after explicit approval. Until then no confirmation is claimed; all leaves, proofs, identities, salts and receipt details stay private.

The independent Python SHA-256 oracle regenerates all seven roots and last-index exact sibling vectors at 1,2,3,9,100,1000,1024 leaves. Native Blood tests pass all five test groups, including 1,000 and 1,024 synthetic leaves and refusal of 1,025. Four smaller test groups pass the VM; the combined 1,000/1,024 case was refused by the VM's 64 MiB execution cap, so do not claim VM or simultaneous-agent capacity. Native bounded hashing is not a throughput benchmark or an authentication/privacy audit.

From service/:
```sh
(cd receipts && python generate_vectors.py)
blood check receipts
blood lint receipts
blood test receipts --engine native --release
blood test receipts --engine vm -k "independent root"
blood test receipts --engine vm -k "hundred synthetic"
blood test receipts --engine vm -k "invalid receipt"
blood test receipts --engine vm -k "proof, salt"
```

No filesystem, process, network, or wallet caps are granted in package.blood.
