# SECRET-IVY-003 independent actual native integration review

This is a source-pinned synthetic isolated local peer test, not production deployment. Architect main design d8aa7793e6875959e44d83db1589289360ef6219 and reviewed PR2 aa10288afe323b7976c13b4a12cc111e186a80e1. Exact v3 native release SHA256 `56df5986eacda91430d1b2c8d1f7cfcf9e0aa3a1282af640fab54bde222b5279`. Exact existing architect native relay SHA256 `00adbfe80abd629d34adece8fccf986ef63606010495f6e05fed3c086b6d9fe7` (unchanged original main SRL1 service).

| Verified actual result | Lab | Same-boot host-clock runtime |
|---|---:|---:|
| Native subprocess calls | 180 | 111 |
| Individual assertions (not unique tests) | 1,376 | 908 |
| Distinct native endpoint roots | 3 | 3 |
| Native encrypted messages, independently decrypted/authenticated | 8 | 8 |
| Real isolated local TCP relay connections | 21 | 19 |
| Cold encrypted journal records, actual byte/order comparison | 16 | 16 |
| Independent admin-signed fresh one-operation certificates | 27 | 19 |
| Signed receipt verification | 2 | 2 |
| Exact persistent native receipt batch rehash and duplicate root | pass | pass |
| Median subprocess elapsed ms | 2.637 | 2.278 |
| Total measured sequential subprocess elapsed ms | 604.578 | 281.081 |
| Opaque/public blobs and process logs scanned | 458 | 294 |
| Known sensitive patterns found | 0 | 0 |

Separate actual 9/9 caller-time/role/mode/hold substitutions refused; all eight synthetic endpoint/admin root inventories unchanged.

The executable generated independent random workspace/admin/endpoint signing seeds and directional pair secrets. Only participating endpoints retained the corresponding pair material. Independently checked exact private credential bindings, public admin/endpoint anchors, signed registry chain and fresh signed challenge, Ed25519 signatures via independent OpenSSL-backed implementation, libsodium XChaCha20-Poly1305 decryption, canonical task/message/correlation/workflow, receipt commitment and separate signed receipt, native private batch root exactly recomputed using privately retained salts/domain, and the original 4/8/4 ordered authorized message counts. The batch witness stayed in private state, not logs. Each successful repeat reused its exact private batch witness and root.

Two actual SIGKILL barriers after durable endpoint commit simulated lost sender delivery and lost receiver ACK. Actual redo retrieved the original committed ciphertext bytes (no resealing), returned exactly one logical effect, and required fresh signed challenge. Actual receiver verified tampered signatures fail closed, relay duplicate PUT exact and changed PUT conflicts, expired/consumed/wrong-role/missing/stale/cross-endpoint/tampered signature/registry cases refused with unchanged physical inventory.

Actual native admin rotation preserved historical verification keys, generated distinct new worker identity/pair keys, cleared a pending old ticket on an unchanged endpoint, and old-ticket replay refused with unchanged state. A new revision2 ticket permitted an unaffected existing idempotent resend. Recipient known higher floor refused old payload before exact install, missing signed registry refused, new generation refused old ciphertext, actual native revocation revision3 removed active worker directions and refused stale, revoked remote and revoked local payloads; historical receipt count/state remained readable. Repeated revocation refused unchanged. Separate immutable public endpoint anchors bound private images; valid donor-state substitution, missing/corrupt/foreign anchor refused status/recovery unchanged, including safe pending temp under invalid donor state. Admin safe pending status left every path/mode/inode/mtime/bytes unchanged, issue/revoke refused without change; explicit recover removed only safe temporary artifact and never adopted it. Physical status tests exclude atime, because reading may update it depending on mount behavior. No claim against hostile same-UID/root or complete root/anchor rollback, and no distributed atomic coordinator or instantaneous unknown revocation.

## Reproduction

Use only the exact independently built pinned native endpoint and existing architect relay release, never real keys. Linux isolated network/user/PID namespace, only loopback; actual test roots are direct private temporary directories. The scripts write only an optional private local locator (not a deliverable) and sanitized receipt.

```sh
outer=$(readlink /proc/self/ns/net)
unshare --user --map-root-user --net --pid --fork --kill-child=KILL \
  python -B review-v3/run_relay_v3.py /verified/endpoint-native \
  56df5986eacda91430d1b2c8d1f7cfcf9e0aa3a1282af640fab54bde222b5279 \
  /verified/secret-relay "$outer" --mode lab --retained-map /private/lab-map.json
# Repeat with --mode runtime --retained-map /private/runtime-map.json.
# verify_mode_v3.py accepts endpoint binary/SHA, outer namespace, lab map, runtime map.
```

Receipts contain sanitized counts, public build hashes, assertion labels, and elapsed timings only. No captured raw packets, endpoint private state, receipt salts, task plaintext, private keys or local locator files published. Test roots intentionally destroyed after independent review. No provider adapter, public network, production authentication, real wallet or funds, Kaspa confirmation, or full root rollback claim. Benchmarks are bounded local sequential process measurements, not concurrency/production throughput.
