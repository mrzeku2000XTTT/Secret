# Secret — verified explicit local operator receipt selection

This is an additive source overlay for the already reviewed `service/relay-inbox-query` owner, not an HTTP/MCP listener or a new authority. The existing local trusted synthetic operator's earlier inventory and slot commands remain compatible. The new two commands expose only explicitly selected metadata and hashes, with exact independently configured roster digest. No new keys, grants, remote providers, task effects, spending, current authority, settlement, production data or V5 fixture. Existing transport inventory service guard remains disabled.

## Exact prior source, selected-only projection

The original reviewed query source at Secret main `81ada6a25ce85b62085d89d96adf720bc2df5c3b` was blob `22dfa72a15eb9c2dee14898717d405af25660a04` and SHA256 `f7b89eb017c8201960b1632f34682de815929d3b7ce15c1650a9261a1b8c3f3e`. The exact prior receiver has 60 pinned source files; this source overlay changes only its query owner and adds selected projection and pure tests (62 files, 59 prior files byte-identical). Do not rewrite original PR11 archived source/receipts. This new source has its own tested exact manifest.

Proposed local command grammar now exercised natively:

```
--synthetic-receipt-query-selected-summary ROOT ENDPOINT_ROOT SCOPE_HEX EPOCH EXPECTED_REV EXPECTED_PIN_HEX ROSTER_SHA256_HEX SLOTS_CSV
--synthetic-receipt-query-selected-detail ROOT ENDPOINT_ROOT SCOPE_HEX EPOCH EXPECTED_REV EXPECTED_PIN_HEX ROSTER_SHA256_HEX SLOT
```

Arguments are independent matching constraints, not credentials. Exact restricted existing synthetic root prefixes, active current provisioned local recipient, installed/observed signed registry revision/pin and scope/epoch, exact canonical complete roster SHA256 (not the trailing checksum). Summary explicitly selects 1–8 sorted unique configured positive decimal slots ≤1024; detail exactly one. The direct byte parser refuses empty, wildcard, leading zero, repeated, unsorted, out-of-bounds, nonconfigured or malformed selection. The same strict inbox primary EX lock (read-only behavior) and endpoint mode-4 secondary SH lock cover all historical verification, including every nonselected row. Pending/lock/root failure refuses without cleanup or partial output. No writes or new state are introduced by querying.

Summary emits only selected slot IDs, counts inside that selection, status, historical receipt verification and diagnostic freshness compatibility. Single detail adds kind, wire length/expiry, stored observation/revision and wire/proof SHA256 only if committed. An uncommitted selected slot never fabricates a proof or hash. No full roster/ledger digest or count, nonselected row properties, identifiers, raw proofs/signatures or ciphertext. The root schema explicitly flags syntheticOnly, metadataAndHashesOnly and historicalObservationOnly; currentAuthority, taskAuthority, delegatedAuthorization, remoteService and settlementEnabled remain false. Diagnostic freshness does not authorize any action, and historical observation is not an indefinitely fresh snapshot.

## Independent native verification results

Fresh exact source stage Blood 0.0.22: check passed; lint 0; eight focused VM tests passed with verdict cache disabled; native release built SHA256 `98e1bd8eef5d38f09dbb9841b13665954c21050863df7315a6f9e17dc0032c0b`. Both actual native isolated tmpfs and ext4 fixture runs use the same independently built local-only binary, earlier exact permitted PR6 synthetic fixture and independently computed disk-byte oracle; they reproduce all original 30 legacy assertion groups in each filesystem plus 52 added groups.

Combined 164 assertion groups, 156 query processes: 56 legacy (16 success, 40 refusal), 100 selected (18 success, 82 refusal), plus 28 listed existing native fixture processes and additional provisioning subprocesses not counted here. All successful selected responses match exact independent expected JSON bytes, not another query's output; legacy query bodies match prior independent disk oracle. Refusals produce zero output and preserve original synthetic roots. Actual controls cover wrong complete roster hash (including trailing checksum), selected subset and uncommitted records, wrong scope/epoch/member/revision/pin, observed-but-uninstalled floor, installed sender and recipient revocations, retained expiry, nonselected corrupt historical signature even when checksums regenerated, bad roster/ledger checksum, unknown pending and actual competing locks. No output contains unselected metadata/global digest/count, private markers, raw envelope identifiers, proof or ciphertext. Only private synthetic fixture data is touched during controlled fixture setup; queries leave actual read state bytes, inode, mode, size and modification times fixed.

See `VERIFICATION.json` and `MATRIX-RESULTS.json`: eight pure VM test groups passed, 17 native acceptance groups fully exercised, six partially exercised and one unrun. Explicit unrun subcases include actual native eight-slot roster (three exercised; parser max-eight VM verified), deliberate host clock rollback/reboot, actual root-replacement race while closing, credential rotation separate from revocation, broader noncanonical duplicate-ledger controls, arbitrary root aliases, and no new HTTP/MCP tests. No pure native-unit test engine result claimed; actual native CLI tests are separate. No production or remote-access authority inferred.

## Reproduction source only

Run on previously reviewed synthetic source, with permitted test environment and exact fixture provenance:

```
sha256sum -c SOURCE-SHA256.txt
python3 -I -B overlay.py --prior-receiver /reviewed/prior/source/receiver --verify-only
python3 -I -B overlay.py --prior-receiver /reviewed/prior/source/receiver --dest /fresh/source/receiver
cd /fresh/source/receiver
blood --db /private/compiler check receipt-pipe
blood --db /private/compiler lint receipt-pipe
blood --db /private/compiler test receipt-pipe --engine vm -k 'selected operator' --timeout 120
blood --db /private/compiler build secret.receipt_pipe.main --release -o /private/selected-query-native
```

Use `generate_selected_qa.py --prior /reviewed/service/relay-inbox-query/verify_query.py --output /fresh/verify_selected.py` to reproduce the exact selected QA source from its pinned earlier harness. The frozen generated source `verify_selected.py` is included. It checks exact native binary / fixture digests and the same earlier QA namespace. In an isolated user/network/PID/mount namespace with private tmpfs or private ext4 directory and no external network, run the exact verified native CLI and the existing prior synthetic multi-inbox, owner, control, endpoint fixture, sealer and QA helper paths:

```
outer=$(readlink /proc/self/ns/net)
unshare --user --map-root-user --mount --net --pid --fork --kill-child=KILL \
  sh -c 'mount --make-rprivate / && mount -t tmpfs -o mode=1777,size=512m tmpfs /tmp &&
    python3 -B "$1" --query "$2" --multi "$3" --owner "$4" --control "$5" \
    --fixture "$6" --sealer "$7" --qa-dir "$8" --query-sha "$9" --outer "${10}"' _ \
  /absolute/verify_selected.py /private/selected-query-native /private/multi-native \
  /private/owner-pipe-native /private/auth-ack-native /private/endpoint-v4-fixture-native \
  /private/sealer-native /private/assembled/PR6/gateway/prototype-v4/process-qa-resume \
  98e1bd8eef5d38f09dbb9841b13665954c21050863df7315a6f9e17dc0032c0b "$outer"
```

Actual ext4 coverage uses a fresh mode-0700 private test directory bind-mounted over /tmp inside the same isolated namespace. Test outputs here are sanitized counts/labels only. No raw fixture, runtime root, executable, private key or proof is included. No actual provider, public peer or V5 fixture. Independent root re-execution is distinct from this fresh worker build and verification.

A future delegated inventory service still requires Ivy's single authoritative observed registry floor and separate transport-domain authorization, independently pinned resource map, signed delegate policy/revocation, three-root canonical lock discipline and durable replay/recovery. The selected projection alone does not meet any remote authority gate.
