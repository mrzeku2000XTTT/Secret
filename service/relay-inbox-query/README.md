# Secret: read-only native multi-inbox receipt inventory and slot query

A narrow, local synthetic metadata observer over the exact previously verified bounded SRAMRC02/SRAMIB02 multi-slot transport ledger. No new persistent file or mutable index, no decryption or re-signing of an encrypted message, no task state, no new authority, and no remote service. All original Ivy V3/V4 code, multi-inbox logic and reviewed receipt verifier are reused unchanged. No restricted V5 fixture or task-lineage work is used.

## Query trust boundary

The caller must be the trusted local synthetic operator with independently configured existing multi-inbox root, separately provisioned endpoint root, exact roster scope and epoch and expected observed revision/pin. These arguments do not establish authority: the route's actual on-disk public anchor and native checked endpoint state must match; locally observed signed history must be completely installed and equal to the expected floor. The query requires an active current local recipient with nonzero scopes and matching actual provisioned credential generation, verified original signed membership plus real native runtime clock advancement. Wrong workspace/recipient, unknown scope/epoch, mismatched or stale expected signed floor, revoked local recipient, endpoint or route corruption, unknown pending state and lock contention refuse with zero output. A caller claiming a floor or anchor cannot bootstrap it.

The existing route lock is acquired with the prior native mode-1 strict pending policy, solely as a lock: no creation, replacement, cleanup, write or data adoption API is called by the query entry. The existing second endpoint read-only slot remains locked during verification. This strict lock policy also refuses unknown pending state in either root; successful/failed queries leave file contents, inode, mode, size and modification timestamps unchanged. Same-EUID compromise, whole-root rollback, global unseen revocation or external authorization are not claimed.

For inventory or even one configured slot, the entire bounded ledger is canonically parsed, stored image/clock validated and every retained owner ticket/receiver signature independently authenticated against the corresponding historical signed registry prefix. A corrupted nonselected row blocks a single-slot query as well as inventory. No fresh recipient ticket is generated/consumed, no original task plaintext is decrypted or checked, no receipt bytes returned. The read-only query observes retained authorized receipt evidence only. A local expected floor argument is not an administrator-signed query authorization, so this entry is restricted to local trusted synthetic operator configuration, not a remote or MCP/HTTP query.

## Metadata/hash output

Inventory returns sorted configured slots (max 8); slot query returns exactly the one selected configured slot while retaining full ledger record count and digest. Unconfigured slot refuses. Empty configured roster reports notCommitted without fabricating a receipt or writing a file. Top-level metadata includes schema, hashed scope, epoch, observed signed revision/pin and checked native time, roster SHA256, ledger SHA256 or null, configured and committed counts. Every response explicitly reports historicalObservationOnly=true, currentAuthority=false, taskAuthority=false, syntheticOnly=true.

Each committed slot reports exact public numeric kind, sequence, original encrypted envelope expiry, stored observation time, stored signed registry revision/pin and ticket issue/expiry, byte counts and SHA256 of original wire, its metadata/AAD, nonce, ciphertext, sender signature, receiver signature, owner signed ticket, full proof frame, offer frame, canonical per-slot inbox image and stored clock. Workspace, sender, recipient, task, message, correlation and scope are represented by hashes of exact original public metadata bytes, not raw identities or IDs. The aggregate outputs do not contain original ciphertext, signatures, receipts, private key material or decrypted message plaintext. Hashes are minimization/integrity metadata, not an anonymity/unlinkability claim.

historicalReceiptVerified means this exact persisted signed historical observation independently verified. observedFreshnessCompatible is a narrow diagnostic for the original stored ticket/offer/wire windows and exact currently observed signed floor: it is never a current authorization decision. Expiry or a newer local signed floor makes it false, even when historical integrity is still true. Active recipient may inspect previously verified historical receipts after the sender is revoked, but cannot treat them as fresh; the newest observed and installed actual local recipient revocation refuses even historical inventory. No task execution, public service, provider connection, Kaspa admission, actual wallet or funds.

## Reproduce

The stage verifies exact prior multi-inbox SOURCE-SHA256.txt and every listed source, reruns chained exact prior source-only staging from reviewed PR6 and the prior ACK/pipe/inbox components, then replaces only the root main in the isolated staged executable. One new additive Blood source implements the query. No source from later V5, runtime data, binaries, keys or external network access is needed to stage.

    sha256sum -c SOURCE-SHA256.txt
    python3 -I -B stage.py --gateway /assembled/PR6 \
      --gateway-manifest /PR6/prototype-v4/gateway-source.sha256 \
      --relay-source /reviewed/service/durable-relay --ack-source /reviewed/service/relay-ack-review \
      --prior-source /reviewed/service/relay-auth-ack-lab --pipe-source /reviewed/service/relay-auth-ack-pipe \
      --inbox-source /reviewed/service/relay-receiver-inbox --multi-source /reviewed/service/relay-multi-inbox \
      --dest /private/new-query-workspace
    cd /private/new-query-workspace/receiver
    blood --db /private/compiler-query check receipt-pipe
    blood --db /private/compiler-query lint receipt-pipe
    blood --db /private/compiler-query build secret.receipt_pipe.main --release -o /private/query-native

CLI forms (local synthetic roots only):
    --synthetic-receipt-query-inventory ROOT ENDPOINT_ROOT SCOPE_HEX EPOCH EXPECTED_REV EXPECTED_PIN_HEX
    --synthetic-receipt-query-slot ROOT ENDPOINT_ROOT SCOPE_HEX EPOCH EXPECTED_REV EXPECTED_PIN_HEX SLOT

Actual native query QA requires exact prior multi-inbox writer, owner pipe, one-slot owner control, reviewed native original V3 fixture and original native sealer binary, plus the existing exact PR6 QA helper assembly. The harness verifies all binary pins, provisions independent synthetic identities and runs actual source-based native writes, then compares every emitted field against a separate disk-byte SHA256 oracle. Run only in private fresh user/network/PID/mount namespace using private temporary root.

    outer=$(readlink /proc/self/ns/net)
    unshare --user --map-root-user --mount --net --pid --fork --kill-child=KILL \
      sh -c 'mount --make-rprivate / && mount -t tmpfs -o mode=1777,size=512m tmpfs /tmp &&
        python3 -B "$1" --query "$2" --multi "$3" --owner "$4" --control "$5" --fixture "$6" --sealer "$7" --qa-dir "$8" \
        --query-sha "$9" --outer "${10}"' _ \
        /absolute/verify_query.py /private/query-native /private/multi-native /private/owner-pipe-native \
        /private/auth-ack-native /private/endpoint-v4-fixture-native /private/sealer-native \
        /private/assembled/PR6/gateway/prototype-v4/process-qa-resume \
        2bbcfb1ef255f4333644c5e5a75a8b20777e56f949560323bd2a92dcee1cac0a "$outer"

For actual ext4 coverage bind-mount newly created private mode-0700 ext4 directory over /tmp inside the private namespace. Publish only sanitized aggregate test receipt, never real query outputs, root images or fixture secrets.

## Verified

Two independent fresh Blood 0.0.22 native Linux release builds from separate source stages and compiler DBs passed check and zero lint findings, byte-identical SHA256 2bbcfb1ef255f4333644c5e5a75a8b20777e56f949560323bd2a92dcee1cac0a.

Each actual private ext4 and tmpfs run: 30 assertion groups, 28 actual native query subprocesses (8 successful, 20 refused), 4 owner, 4 control, 3 multi-slot writes/init and 3 native sealer calls. Combined: 60 assertion groups, 56 actual native query processes (16 successful/40 refused), 84 listed native subprocesses. Additional native original fixture processes provision independent workspaces, produce and install actual signed registry floors/revocations. Exact disk-byte independent oracle checks every declared metadata/hash field and status. Tests include empty and uncommitted roster queries, wrong scope, epoch, expected floor/pin, unprovisioned slot, wrong local recipient/unrelated workspace, extra arg, unknown pending, real locks, invalid nonselected historical signature with regenerated checksums, expired receipt, and actual independently observed/installed sender and recipient revocations. Every successful query checked exact disk files and private endpoint state unchanged; every refusal emits no output. Every response scanned for raw identifiers, opaque wire/ciphertext, signature, receipt, plaintext, and independent fixture-private markers. No actual task effects, providers, public networking, wallet or funds. Exact sanitized VERIFICATION.json contains aggregates and labels only.
