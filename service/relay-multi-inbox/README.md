# Secret: bounded independently provisioned eight-slot recipient transport inbox

A source-only synthetic extension of the previously verified one-route recipient inbox. It preserves the original SRAIBX01 per-slot image, Ivy V3 encryption and endpoint parsing, receipt verification, two-slot POSIX locking and atomic file CAS. This is not a second simultaneously active store in the existing runtime: the isolated prototype has a single dedicated atomic transport.inbox file in a separately configured synthetic root. It is not Ivy's ordered task state, a generic task execution endpoint, current network admission, or a public provider connection.

## Boundaries and format

A trusted local operator initializes a separate mode-0700 synthetic route root and pins the independently provisioned recipient's actual public endpoint anchor, one exact scope/epoch, and a canonical sorted roster of 1–8 pairs (slot, exact opaque encrypted wire SHA256). Slot bounds are 1–1024; all slots and all ciphertext pins must be unique. Wrong/duplicate/unsorted coordinates or oversized roster refuse before installation; subsequent bootstrap cannot overwrite the fixed roster. The configured route root and independently provisioned endpoint root (distinct strict synthetic prefixes) are local arguments and never selected by an incoming frame.

SRAMRC02 roster image: magic 8, public anchor 136, scope 32, epoch u64 LE, count u8, sorted rows (slot u16 LE, wire digest 32), SHA256 corruption checksum 32. Maximum 489 bytes.

SRAMIB02 ledger image: magic 8, exact roster image SHA256 32, latest committed verified runtime clock anchor 88, count u8, sorted rows (slot u16 LE, image length u32 LE, unchanged SRAIBX01 per-slot image containing checked clock, exact original opaque offer and signed recipient proof), SHA256 checksum 32. At most eight rows, maximum 267,681 bytes. The global latest clock must be an exact retained row clock and no retained row may be newer or on a different boot tag. No separate mutable replay index, counter, receipt file or task state. A single locked exact CAS and readback publishes all rows including the new signed receipt. The primary route write lock and original independent endpoint read lock are both held across verification and commit, and released before returning a receipt.

Each new receipt runs the unchanged reviewed native recipient path, independently reconstructing and checking installed signed registry/current local floor, freshness challenge, active identity/pair generations, original sender signature and AEAD decryption and canonical typed payload. As in the one-slot prototype, no plaintext or private key is written to the transport ledger. The existing receipt commitment and receiver signature are unchanged. Retained rows derive original sender+message ID and sender+nonce directly from exact opaque wire: reusing either coordinate for a different slot refuses even if that wire is correctly encrypted, signed and provisioned. This replay boundary covers only the single configured scope/epoch/dedicated roster root, not all workspaces. No task correlation/sequence/lifecycle policy is implemented here.

On every fresh commit or retry, the bounded historical receipt integrity pass verifies each retained ticket's original owner signature against the local anchor, the original signed registry prefix pinned by that ticket at the recorded native observation time, active original participants/pair and the original receiver public signature. This uses the same previously reviewed domain-separated commitment fields and existing native signature verifier, not new crypto. It is deliberately a historical boolean only; it cannot issue a receipt or confer current freshness, trust authority or acceptance. At most eight historical rows are checked; the exact registry chain previously installed by the local endpoint supplies all prefixes. Unkeyed checksum recomputation cannot replace a retained signature. The current request still independently revalidates exact current owner ticket, trusted installed floor, actual current runtime clock and decryption path.

A retry for an already committed slot must provide the byte-identical prior offer and owner ticket and yield the same deterministic verified signature. It checks both the persisted inbox clock and separately provisioned endpoint clock using a single actual native host sample. It returns exact historical receipt only when it is still currently valid; no disk writes. A newly accepted different slot can preserve older historic receipts under advanced observed signed registry or prior expiry, while refusing old-current proof release. Unknown or unavailable pending states, corrupt images, invalid proofs, scope mismatch, unlisted slot, wrong ciphertext/pin, new valid owner challenge at occupied coordinate, stale floor, expiry, lock contention and private root errors fail closed. The new CLI has no delete/retention/GC or migration action and does not auto-adopt or clear pending data.

The scope is intentionally small: eight independently provisioned ciphertext slots in one separate synthetic root; not a general message transport service, globally unique replay registry, task ledger, nonce/sequence policy across multiple roots, public listener, actual agent execution, provider account, actual Kaspa state, wallet or funds. No stale receipt can replace current authorization. Trusted local storage and same-boot checked clocks do not establish hostile same-UID/entire-root rollback or hardware power-loss protection. Exact historical verification does not re-decrypt old plaintext or claim old effects are now authorized. This package does not use or alter any later Ivy V5 fixture or restricted task-lineage work.

## Actual private native verification

Direct OS pipe joins three native processes: owner offer stdout → multi-slot recipient stdin → owner accept stdin. Eight native sender-sealed independent messages (unique IDs and nonces) are received out of order. On third admission, native receiver is genuinely SIGKILLed after stable atomic multi-row image commit and before proof leaves; independent owner reads EOF and remains pending. After cold exact retry, recipient ledger remains byte-identical and original owner commits its own ACK. All eight exact retry proofs independently verified, no retained row changes.

A separate roster adversarial test uses original native sender to seal same message ID with new nonce, and independent synthetic test oracle to build correctly signed/AEAD-valid ciphertext with deliberately repeated nonce and new message ID. Both pass prior native read-only recipient verification and fail the new cross-slot replay gate. Alternate valid owner challenge at occupied coordinate also passes prior native read-only recipient but cannot replace the persisted receipt. Recomputed outer/per-row/proof unkeyed checksums after changing prior recipient signature do not admit genuine unrelated append. A fresh new slot under later native signed history preserves exact old row while old-current release refuses. Another independent two-slot lab commits short-lived valid receipt, lets it expire, refuses release then allows genuine independent new slot retaining original expired row. No actual private credentials, plaintext or seed enter transport images; private endpoint roots are unchanged by transport operations.

## Reproduce

Stage checks exact prior one-slot inbox SOURCE-SHA256.txt and every listed file, reruns earlier exact source-only staging from pinned reviewed PR6, prior receiver ACK/pipe and original route inbox dependencies, then replaces only the prior synthetic root main definition in private stage. Two new Blood files add bounded container and nonauthorizing historical receipt integrity. Prior ACK, recipient V3 crypto, endpoint, queue, locking and per-slot inbox source remain unchanged. No later V5 fixture, actual credentials, network services or binaries are staged.

    sha256sum -c SOURCE-SHA256.txt
    python3 -I -B stage.py --gateway /assembled/PR6 \
      --gateway-manifest /PR6/prototype-v4/gateway-source.sha256 \
      --relay-source /reviewed/service/durable-relay --ack-source /reviewed/service/relay-ack-review \
      --prior-source /reviewed/service/relay-auth-ack-lab --pipe-source /reviewed/service/relay-auth-ack-pipe \
      --inbox-source /reviewed/service/relay-receiver-inbox --dest /private/new-multi-workspace
    cd /private/new-multi-workspace/receiver
    blood --db /private/compiler-multi check receipt-pipe
    blood --db /private/compiler-multi lint receipt-pipe
    blood --db /private/compiler-multi build secret.receipt_pipe.main --release -o /private/multi-native

CLI only: --synthetic-receipt-multi-init ROOT ENDPOINT_ROOT SCOPE_HEX EPOCH PACKED_ROSTER_HEX (1–8 sorted 34-byte slot/digest rows, independently configured by local operator); --synthetic-receipt-multi-commit ROOT ENDPOINT_ROOT OWNER_TICKET_HEX (offer stdin/receipt stdout); --synthetic-receipt-multi-hold ... test-only postcommit stderr marker, no proof stdout before real SIGKILL. No public endpoint.

Harness uses exact prior read-only recipient/owner pipe, one-slot control, V3 synthetic fixture and sealer binaries with existing pinned PR6 synthetic QA assembly. Run in private new user/network/PID/mount namespace, all synthetic roots only:

    outer=$(readlink /proc/self/ns/net)
    unshare --user --map-root-user --mount --net --pid --fork --kill-child=KILL \
      sh -c 'mount --make-rprivate / && mount -t tmpfs -o mode=1777,size=512m tmpfs /tmp &&
        python3 -B "$1" --multi "$2" --owner "$3" --recipient "$4" --control "$5" --fixture "$6" --sealer "$7" --qa-dir "$8" \
        --multi-sha "$9" --outer "${10}"' _ \
        /absolute/verify_multi.py /private/multi-native /private/owner-pipe-native /private/receiver-pipe-native \
        /private/auth-ack-native /private/endpoint-v4-fixture-native /private/sealer-native \
        /private/assembled/PR6/gateway/prototype-v4/process-qa-resume \
        fb8a082edc67ff83db6251c947db9bb7f7503e6c3c8c3123e38d342c44777143 "$outer"

For actual ext4 coverage bind-mount new private mode-0700 ext4 directory over /tmp within separate namespace. All private test data retained only locally or discarded, never source publication; aggregate verification only.

## Verified

Two independent fresh Blood 0.0.22 native release builds/DB paths check and lint0, byte-identical native SHA256 fb8a082edc67ff83db6251c947db9bb7f7503e6c3c8c3123e38d342c44777143. Both actual private ext4 and tmpfs: 36 independent assertion groups, 44 multi-slot native receiver, 46 native owner, 40 native control, 6 prior read-only recipient and 15 original native sealer calls, 13 direct three-process native pipelines and one real postcommit recipient SIGKILL. Combined: 72 assertion groups, 302 listed native subprocesses, 26 direct owner/recipient/owner OS pipe paths, two genuine recipient postcommit kills. Includes full eight-slot acceptance/cold reopen and independent signed verification, message ID and nonce reuse refusal, corrupted historical signature refusal, advanced signed floor/current vs historical and expired retained receipt. Exact aggregate in VERIFICATION.json. No actual current network, provider, task-effect or wallet authority.
