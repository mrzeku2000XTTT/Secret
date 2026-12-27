# Retained historical receipt batch: exact source-only QA plan

**UNRUN. Do not compile or execute while other compiler/RPC jobs are active.** This package adds no runtime source and makes no claim of new verification. It provides a minimal deterministic extension of the previously independently verified selected native query QA using exactly its earlier permitted synthetic PR6/V3 native fixture and PR13 local query path. No V5, actual private account keys, external providers, network/RPC, task writes, funds, receipt issuance or anchoring. No existing source or external file was deleted, no fixture run, no new compiler DB.

## Pinned stage and build plan

The proposed batch source overlay remains the exact independently statically checked proposal:
- Prior verified PR13 receiver source manifest (62 files): SHA256 `7000294c81bbbe2a1e47aeec478d6f0a7e491b07b7f24a95b451aa5e381a9319`.
- Source proposal manifest: `087a268365c1e7ae622e3ad684d224263390dee5f1a299ffc5da0024683a88b2`.
- Exact proposed output receiver (64 source files, 58 prior unchanged, four existing owner changes, two additions): manifest `2be8ef5e091a495863f40e742fb64ad58b224852926291d474d7807d431ef70a` in PROJECTED-RECEIVER-SHA256.txt.
- Existing verified selected QA source SHA256 `c87fa897064b3ecb3fc9531c29ba577d513d84964eb52b244c295c9c7d0735f5`; generated extension SHA256 `beba382128e75ed06c4ba8e1b7c9111f1061b50e6510602c3f2d26e750d38738`. Prior nine QA helper source pins, four older V3 source oracle pins and all five exact retained fixture native binary hashes rechecked in STATIC-PIN-PLAN.json. No real keys loaded during these source/hash checks.

For the next **separately approved** capped-memory scratch execution, choose an existing permitted suitably bounded memory/source workspace, no hidden scratch fallbacks. Do not alter the prior 62-file receiver or share its compiler DB with the new workspace. Verify resource headroom with the architect first; if simultaneous compiler jobs or budget conditions prohibit the test, leave this plan unrun. No cleanup/deletion of current work.

```
# Source-only preflight
sha256sum -c SOURCE-SHA256.txt
python3 -I -B /reviewed/proposal/overlay.py --prior-receiver /verified/pr13/receiver --verify-only
# Only after approved capped scratch and RPC jobs have cleared:
python3 -I -B /reviewed/proposal/overlay.py --prior-receiver /verified/pr13/receiver --dest /fresh/capped-scratch/receiver
cd /fresh/capped-scratch/receiver
sha256sum -c /reviewed/qa/PROJECTED-RECEIVER-SHA256.txt
export BLOOD_OFFLINE=1 BLOOD_TOOLCHAIN_AUTO=0 BLOOD_NO_VERDICT_CACHE=1
blood --db /fresh/capped-scratch/db check receipt-pipe
blood --db /fresh/capped-scratch/db lint receipt-pipe
blood --db /fresh/capped-scratch/db test receipt-pipe --engine vm -k 'retained batch' --timeout 120
# Preserve earlier verified pure selected tests separately:
blood --db /fresh/capped-scratch/db test receipt-pipe --engine vm -k 'selected operator' --timeout 120
blood --db /fresh/capped-scratch/db build secret.receipt_pipe.main --release -o /fresh/capped-scratch/retained-batch-native
sha256sum /fresh/capped-scratch/retained-batch-native
```

The exact future native binary hash is unknown until build. Check/lint/pure test and native build remain unrun. Do not claim native pure-unit or eight-actual-committed-slot tests based on this plan.

## Exact original historical signature and independent proof oracle

Generated source extends old selected QA without removing its original 82 groups. Independent oracle reconstructs canonical configured roster from the actual earlier synthetic fixture anchor and known configured wire pins, comparing actual file bytes to it rather than using an untrusted roster as its own trust reference. Receipt rows are parsed from existing exact private synthetic disk bytes under isolated test. It verifies:
- canonical complete roster and original route digest (exact anchor/scope/epoch/slot/wire SHA256);
- owner-signed original freshness ticket (public signature verification only) and independently parsed signature-chain history, exact historical sender/recipient public keys, generations, active pair and validity windows;
- exact original SECRET-SRL2-RECEIVER-ACK-REVIEW-V1 fixed-order transport commitment: workspace/admin/genesis, scope/slot/epoch, sender/recipient keys/generations, task/message/correlation, sequence, kind, wire expiry/hash, signed registry revision/pin, owner ticket hash, challenge/expiry, runtime mode 2. The **actual stored** 64-byte recipient signature is checked independently against the exact commitment using original SECRET-IVY-001-RECEIPT-V1 message format. Proof checksum is not a signature; no reconstructing receipts from selected metadata or proofSha256, no re-signing.
- same purpose-specific domain over independently configured scope/epoch/full roster pin/private test nonce and exact original verified receipt commitment/signature + explicit private test salt, existing tree leaf/node/root format including count and odd promotion; verifies each independent membership path privately. Native response compared byte-for-byte with aggregate-only independently computed JSON. No private proof or raw values logged.

Fixed repeated-byte nonces/salts are **test-only, never production** and provided only in private stdin; previously approved local synthetic fixture setup alone creates its ephemeral test identities. No new real keys or grants. Verify private root bytes/inodes/modes/mtimes remain exact for successful/refused query. Harness adds valid one/two committed selected cases, alternate test domain/salt root, expired historical proof and current installed sender revocation historical proof; carefully tests absence of current authority. Refuses uncommitted/invalid selection, wrong roster/scope/epoch/member/floor, invalid/missing/excess private material, zero/duplicate nonce/salts, metadata-shaped input, extra args, pending/lock, corrupt nonselected signature, uninstalled floor, stale floor, recipient revocation. Scan all successful outputs for raw proof/ticket/signature/commitment, salts/nonces/domain, private sibling path, unrelated receipt data and fixture-private markers; output sanitized labels/counts only.

## Actual future isolated QA command

Use only the already permitted exact previous native fixture binaries and independently reviewed earlier helper sources (all pinned above). Run future generated harness in a **new private user/network/PID/mount namespace**, tmpfs first, no public peers or external services. The prior harness provisions only explicitly synthetic ephemeral state inside the mount; its own test-created sentinels/roots may be restored/disposed there, never shared workspace cleanup. Do not publish private test roots, executable, raw output, proofs or keys.

```
query_sha=$(sha256sum /fresh/capped-scratch/retained-batch-native | cut -d' ' -f1)
outer=$(readlink /proc/self/ns/net)
unshare --user --map-root-user --mount --net --pid --fork --kill-child=KILL \
 sh -c 'mount --make-rprivate / && mount -t tmpfs -o mode=1777,size=128m tmpfs /tmp && \
 exec python3 -B "$1" --query "$2" --multi "$3" --owner "$4" --control "$5" \
 --fixture "$6" --sealer "$7" --qa-dir "$8" --query-sha "$9" --outer "${10}"' _ \
 /absolute/verify_retained_batch.py /fresh/capped-scratch/retained-batch-native \
 /private/prior/multi-native /private/prior/owner-pipe-native \
 /private/prior/auth-ack-native /private/prior/endpoint-v4-fixture-native \
 /private/prior/sealer-native /private/prior/assembled/PR6/gateway/prototype-v4/process-qa-resume \
 "$query_sha" "$outer" > /fresh/sanitized-receipt.json
python3 -I -B check_expected_receipt.py --receipt /fresh/sanitized-receipt.json --filesystem tmpfs
```

The earlier private ext4 synthetic QA can be repeated later only if separately permitted resource budget and fresh private bind mount are approved. No need to materialize another large stage.

**Future expected counts, not actual result:** previous 82 groups/78 query calls (legacy 28/8 successes/20 refusals, selected 50/9 success/41 refusal) must reproduce. New batch 36 groups/34 calls (5 root-exact successes, 29 refusals), aggregate expected 118 groups/112 native query calls, 22 successful outputs, plus same 4 control +3 multi +4 owner +3 sealer separately listed native calls, independent provisioning calls not counted. check_expected_receipt.py validates only aggregate sanitized QA result. Actual proof paths remain private and no current authority, funds, payment or anchor is granted.
