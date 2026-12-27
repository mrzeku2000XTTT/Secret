# Secret: one-route durable recipient transport inbox

A small native synthetic integration using the existing independently configured private receipt pipe, original Ivy V3 encrypted envelopes, and reviewed V4 two-slot POSIX adapter. The previous read-only recipient verified and signed a receipt but did not persist ciphertext or receipt. This candidate atomically persists both before returning the recipient proof. It is **not** Ivy's ordered task-message ledger, task-effect authorization, arbitrary agent enrollment, live messaging deployment, or real provider integration.

## Exact receiver boundary

The independently provisioned trusted local operator initializes the dedicated route root with the previously verified immutable route format (scope, epoch, slot, ciphertext hash and actual endpoint public anchor). The original independently provisioned recipient's private endpoint root remains separate and read-only, while the receipt inbox lives in its own mode-0700 route root. No new private key formats or cryptography are introduced. Only accepted synthetic root prefixes and actual existing native filesystem locks, permissions, CAS, fsync/rename and exact readback are used.

The native process reads one bounded private stdio SRAREQ01 offer and locally supplied signed freshness ticket, refusing wrong lengths, invalid hashes or frames. It opens its own configured route root for writing and the separately configured original endpoint via the existing V4 second read-only slot. Both locks remain held through receipt validation and stable CAS. An independently checked current local endpoint floor and one native host clock sample qualify the unchanged original signed membership/recipient identity/pair and owner-signed challenge. The original recipient proof function independently verifies the sender signature, opens the original AEAD envelope and checks canonical typed plaintext using the reviewed code. Only then is the exact original ciphertext-bearing offer and signed receipt saved in one immutable logical transport inbox image; no task store or plaintext is saved. The process closes both locks before it can publish any proof.

Image SRAIBX01 is fixed header (magic 8, SHA256 of canonical local route 32, checked persisted native runtime clock anchor 88, offer length u32 LE), exact SRAREQ01 offer, exact SRARSP01 proof 328, SHA256 corruption checksum 32. Maximum 33,434 bytes total. The original OS clock format SECRTM02 is retained, not replaced. Independent exact signed ticket and recipient proof, not image checksum, authenticate the receipt. Structural parser also checks route coordinate, exact ciphertext digest and ticket-challenge/revision/pin/time relationships.

A subsequent retry must supply the exact committed offer and exact owner ticket. A single host clock sample must advance both the stored inbox clock and the independently read endpoint clock; current signed floor and exact receipt verification are repeated. The deterministic freshly verified native recipient signature must match the stored proof byte-for-byte. Only then may that saved proof be emitted again, with no new write. A different valid owner ticket or new legitimate challenge on the same configured coordinate cannot replace the immutable historical receipt. Expired ticket, locally observed newer signed floor, altered proof, malformed clock, unknown pending image, lock contention and corrupt disk bytes fail closed. It does not auto-delete or adopt unknown pending temp. The older read-only receipt pipe is a separate transport-observation experiment and is not an alternate entry in this inbox binary.

This is a one-route, one-ciphertext, one-committed-receipt proof. Trusted local operator cannot reinitialize the same dedicated route through the reviewed init path. No per-workspace global replay registry, arbitrary route provisioning, group messaging, task status, nonce/correlation/sequence authority, multi-slot receive ledger, cross-store global atomic commit, live provider/network connection, Kaspa anchor, wallet or funds. It does not claim unseen revocation, hostile same-UID modification, hardware power-loss, or whole-root rollback protection. No real service data or keys enter the synthetic fixture. No external listening socket. Recipient and owner are independently durable; sequential proofs, not a distributed transaction, make legitimate cold retry idempotent.

## Actual process tests

The direct OS pipe joins separate native owner offer → native receiver inbox → independent native owner acceptance processes. In one test recipient is killed following stable inbox commit but before emitting proof; owner reads EOF and refuses without changing pending state. Cold recipient reopens existing inbox and sends the exact proof; then the owner is killed following stable terminal ACK, before success. The exact final cold retry performs no duplicate write on either side. In a second separate synthetic route root, the native receiver is killed after its image commit with exactly zero proof bytes on stdout, restarts, and returns the exact persisted receipt idempotently.

The separate runtime checks use a genuine original independently provisioned local recipient, native original sender sealer, reviewed original V3 signed registry update fixture, and independent Ed25519 public verification of the returned receipt. Two native lock-contention tests refuse while the original route or endpoint lock is held. Actual bad encrypted sender signature cannot create inbox. A valid alternative signed ticket and a valid fresh owner challenge both succeed through the previous read-only observation tool, but cannot overwrite committed receiver state. Corrupted checksum, cryptographically invalid stored signature despite recomputed unkeyed checksums, invalid stored clock, expired signed ticket and unknown pending image refuse without mutation. Previously saved receipt survives locally observed and installed newer signed history, while further release of stale authorization is denied. Test-only manipulated disk data is entirely newly created synthetic private data.

## Reproduction

Use exact prior PR6 assembly and source-only prior modules already verified. The new stage confirms the previous receipt-pipe SOURCE-SHA256.txt pin, every listed source, and its independently verified prior stage script. It reruns only that source-only staging from exact public reviewed dependencies (no real credentials, access to private user data, or later Ivy V5 fixture). Then stages two new Blood sources, removing only the previous read-only recipient root `main` from the staged package. All original receipt proof validation, queue, endpoint state parsing, task types and crypto code remain unchanged. The narrow additive endpoint accessor takes one native typed clock sample, allowing current checks against both clocks without changing either private endpoint or Ivy task state.

    sha256sum -c SOURCE-SHA256.txt
    python3 -I -B stage.py --gateway /assembled/PR6 \
      --gateway-manifest /PR6/prototype-v4/gateway-source.sha256 \
      --relay-source /reviewed/service/durable-relay --ack-source /reviewed/service/relay-ack-review \
      --prior-source /reviewed/service/relay-auth-ack-lab --pipe-source /reviewed/service/relay-auth-ack-pipe \
      --dest /private/new-inbox-workspace
    cd /private/new-inbox-workspace/receiver
    blood --db /private/compiler-inbox check receipt-pipe
    blood --db /private/compiler-inbox lint receipt-pipe
    blood --db /private/compiler-inbox build secret.receipt_pipe.main --release -o /private/inbox-native

Native CLI only: `--synthetic-receipt-inbox-init ROUTE_ROOT ENDPOINT_ROOT SCOPE_HEX EPOCH SLOT WIRE_SHA_HEX` (explicit local config); `--synthetic-receipt-inbox-commit ROUTE_ROOT ENDPOINT_ROOT OWNER_TICKET_HEX` (offer stdin, proof stdout); `--synthetic-receipt-inbox-hold ...` (lab-only lost-response marker stderr after durable receipt commit and both locks close; zero stdout before death). No network server.

Use existing exact owner/receiver pipe binaries, prior one-slot control, exact earlier PR6 native synthetic fixture and sealer with the reviewed fixture QA assembly. Harness verifies all binary SHA256 pins and refuses nonisolated network/mount state. Run with separate native user/network/PID/mount namespace and private /tmp:

    outer=$(readlink /proc/self/ns/net)
    unshare --user --map-root-user --mount --net --pid --fork --kill-child=KILL \
      sh -c 'mount --make-rprivate / && mount -t tmpfs -o mode=1777,size=512m tmpfs /tmp &&
        python3 -B "$1" --owner "$2" --receiver "$3" --inbox "$4" --control "$5" --fixture "$6" --sealer "$7" --qa-dir "$8" \
        --inbox-sha "$9" --outer "${10}"' _ \
        /absolute/verify_inbox.py /private/owner-pipe-native /private/receiver-pipe-native /private/inbox-native \
        /private/auth-ack-native /private/endpoint-v4-fixture-native /private/sealer-native \
        /private/assembled/PR6/gateway/prototype-v4/process-qa-resume \
        c9f8e4fa2f52458f10ac59e1bfe5a41a442f46239a83c601f1c80172fb3b315b "$outer"

For actual ext4 coverage bind-mount a newly created private mode-0700 ext4 directory over /tmp inside the separate namespace. All test roots and ephemeral fixture secrets remain inside this private mount; source publication contains no runtime receipt, signature, message plaintext, ciphertext, credential, or binary. Publish only sanitized aggregate results.

## Verified

Two fresh independent Blood 0.0.22 native release builds, using distinct source workspace/compiler databases, passed check and zero lint findings and were byte-identical SHA256 c9f8e4fa2f52458f10ac59e1bfe5a41a442f46239a83c601f1c80172fb3b315b. On actual private ext4 and tmpfs each: 27 independent assertion groups, 26 inbox, 13 owner, 12 control, 2 original read-only recipient and 1 sealer calls; three direct native three-process pipelines and three actual SIGKILLs (two receiver, one owner). Combined: 54 assertion groups, 108 listed native subprocesses, six direct native pipelines, six genuine postcommit-before-proof/success process kills. Additional actual independently provisioned fixture processes install the signed registry. Exact aggregate receipt in VERIFICATION.json. No actual task effect, provider, wallet, funds, public network or Kaspa authority.
