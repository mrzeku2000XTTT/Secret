# Secret synthetic authenticated transport ACK transition

One bounded **local synthetic native process** proof, separate from the ordinary SRL2 relay, its proposal-only epoch planner, and Ivy's authorized task-effect store. Unlike SRL2's deliberately unauthenticated digest ACK, this candidate accepts only the configured receiver's signature over the reviewed public receipt observation plus an owner-signed freshness ticket matching a locally generated, durable challenge. No external provider, real funds, current Kaspa connection, actual agent execution or public listening.

## Trust and storage

The initial bootstrap is a **trusted local operator action**, never a network request. A separately provisioned public V3 endpoint anchor (workspace, administrator public key, genesis, receiver ID), exact signed registration lineage matching the required revision and pin, fixed expected opaque scope/epoch/slot, and one pending canonical encrypted V3 envelope are pinned in the relay's private lab root. The staged public-anchor parser only decodes the original SECANC03 public layout and checksum; trust comes from the separately authorized local owner bootstrap and verified history, not from checksum or a self-asserted packet. The reviewed original V3/V4 packages are unchanged; the narrow public structural accessor is staged solely for this prototype.

Subsequent acknowledge inputs **do not** accept an anchor, history, scope, epoch, slot, challenge or public ciphertext digest to substitute for a receiver signature. The exact local state determines them. The native issue path checks the trusted receiver, active sender/pair, unexpired envelope and prior persisted native clock anchor, then creates a fresh libsodium-generated challenge and seals its issue/expiry window in storage before returning it. Repeated issue returns the same still-valid challenge without writing. The owner-signed V3 freshness ticket must authenticate the exact local pending challenge and fit its time window; the independent registered receiver must sign the exact scope/epoch/slot/ciphertext/participant-generation/registry/ticket commitment from the prior read-only ACK verifier. The relay itself does not decrypt or possess endpoint private keys. It uses the previously verified pure Blood SRL2 queue codec and unchanged reviewed POSIX C syscall bridge.

Only following successful native verification does Blood invoke the original queue's internal ACK transition. One exact CAS image contains the original pending canonical queue, exact now-terminal queue, public signed ticket, exact receiver signature, pinned history, checked runtime anchor and spent challenge. A matching still-current byte-identical retry returns the stored transport result without changing files; altered or stale/expired proof refuses. A newer signed registry floor may be installed only by the explicit local control, exactly next revision and original signature lineage. It invalidates any still-pending challenge; it also prevents a prior now-revoked receipt from being reaccepted as current, while preserving already committed terminal history. Never roll the required floor backwards.

The bounded SRAUTH01 image is integrity-hashed and structurally revalidated on reopen. It intentionally retains the original pending single-slot snapshot as well as the terminal queue to check exact duplicate proof, so the one opaque payload can occupy twice its actual bytes. Caps: one slot only, 32KiB original wire, 60,000-byte signed registry history and 130,000-byte overall encoded state. Immutable scope/epoch and slot are not an epoch activation, data reclamation or arbitrary multi-agent queue. Hash integrity is not hostile-disk authentication. Only trusted EUID mode-0700 synthetic roots under /tmp/secret-ivy003-authack-*; existing native filesystem bridge anchors path and exclusive lock, exact CAS, fsync/rename and readback. Pending unknown temp/corrupt state fails closed; no automatic recovery/adoption. No hardware-power-loss or hostile same-UID or whole-root rollback claim. Locally observed signed revocation is not instant globally unseen revocation.

The native binary is a separate local test CLI: --synthetic-auth-ack-init ROOT ANCHOR_HEX HISTORY_HEX REV PIN_HEX SCOPE_HEX EPOCH SLOT OPAQUE_WIRE_HEX; --synthetic-auth-ack-issue ROOT; --synthetic-auth-ack-commit ROOT OWNER_TICKET_HEX RECEIVER_SIGNATURE_HEX; --synthetic-auth-ack-hold ROOT OWNER_TICKET_HEX RECEIVER_SIGNATURE_HEX (test-only lost-response barrier); --synthetic-auth-ack-floor ROOT NEXT_REV PIN_HEX SIGNED_HISTORY_HEX (explicit owner local control). No listening socket, task store, provider, or actual agent execution. Hold writes only a distinct test marker after durable commit and closes the lock, with no success response before death.

## Reproduction

Using pinned PR6 public assembly and the reviewed SRL2 queue and recipient ACK verifier source-only releases already in Secret, stage into a fresh scratch workspace:

    sha256sum -c SOURCE-SHA256.txt
    python3 -I -B stage.py --gateway /path/to/exact/assembled/PR6 \
      --gateway-manifest /path/to/PR6/prototype-v4/gateway-source.sha256 \
      --relay-source /path/to/reviewed/service/durable-relay \
      --ack-source /path/to/reviewed/service/relay-ack-review \
      --dest /private/new-auth-ack-workspace
    cd /private/new-auth-ack-workspace
    blood --db /private/compiler-db check auth-ack-lab
    blood --db /private/compiler-db lint auth-ack-lab
    blood --db /private/compiler-db build secret.relay_auth_lab.main --release -o /absolute/path/to/auth-ack-native

Stage verifies 18 exact PR6 source dependencies, original queue codec, exact previously reviewed POSIX bridge and recipient ACK verifier. It copies no private endpoint state, runtime captures, key, provider account, binaries or production credentials. The additional public anchor parser is staged beside the exact provision source and does not modify that upstream package in GitHub.

The actual independent test requires the already reproduced exact synthetic V3 endpoint fixture (SHA256 86e24ca2dcb55485bb5f3480cee07b7d42992e91d7260d1a22abdb942fa02eae), sealed-payload fixture (SHA256 6d6e205794a4f26ab76126ff8b012251ebf46f5c1c4632a5e0e6aa9146c90bdb), and the exact existing PR6 assembled QA directory with its verified public helpers staged (PR6 prepare_fixture.py). It uses only the ScopedFixture factory to provision independent synthetic identities; it does not initialize the Ivy task gateway. The already-reviewed native sealer creates an actual encrypted fixture. The independent recipient-side Python oracle verifies its sender signature and decrypts the synthetic plaintext before signing the transport receipt; relay processes receive only opaque ciphertext/public proof. Neither endpoint seed nor plaintext is forwarded into the relay.

Run in a private user/network/PID/mount namespace with only loopback and a private synthetic tmpfs or a new private ext4 bind mount:

    outer=$(readlink /proc/self/ns/net)
    digest=$(sha256sum /absolute/path/to/auth-ack-native | cut -d' ' -f1)
    unshare --user --map-root-user --mount --net --pid --fork --kill-child=KILL \
      sh -c 'mount --make-rprivate / &&
             mount -t tmpfs -o mode=1777,size=512m tmpfs /tmp &&
             python3 -B "$1" --binary "$2" --binary-sha "$3" --qa-dir "$4" --fixture "$5" --sealer "$6" --outer "$7"' _ \
      /absolute/path/to/verify_transition.py /absolute/path/to/auth-ack-native "$digest" \
      /absolute/path/to/assembled/gateway/prototype-v4/process-qa-resume \
      /absolute/path/to/endpoint-v4-fixture-native /absolute/path/to/sealer-native "$outer"

Dedicated ext4-backed directory mode 0700 can be bind-mounted over /tmp inside that same new private namespace for the separate disk test; it holds only synthetic test data. Do not publish test disk contents or run using real identities. The script emits only aggregate checks and booleans.

## Acceptance scope

This proves a bounded local authenticated ACK state transition, **not** real recipient delivery, task authority, production enrollment, or network epoch activation. Future integration requires actual recipient-side verified ordered-channel receipt generation, independently authenticated operator/peer route provisioning, and atomic joint transport/task-state policy owned by the relevant integration. Do not expose the old SRL2 digest ACK as an alternative authenticated path. The ordinary SRL2 and existing Ivy runtime remain unchanged.


Independent final native builds from separate staged workspaces and compiler databases both passed check and zero lint findings, and were byte-identical: SHA256 c2bac7566ff916e7ead8aa846d6d82bbf1cedabca429ddd900bef1a1afd65025. Actual isolated ext4 and tmpfs tests each ran 29 distinct native ACK CLI subprocesses, 25 independent assertion groups and one genuine SIGKILL after stable receipt/terminal-state commit but before any success response. Combined: 58 native ACK subprocesses, 50 assertion groups, two actual lost-response process kills. The independent recipient verified/decrypted its synthetic sealed envelope before signing; the relay root never received the recipient's private keys or task plaintext. Both traces checked locally observed signed revocation, expired saved proof, server-created challenge, wrong owner/receiver/scope/epoch/slot, and refusal of the public ciphertext digest substituted as a signature. The pending challenge cannot be extended by retry: expiry refuses; the only implemented invalidation is an explicitly verified next signed floor. No general challenge refresh, multi-slot authenticated queue, real wire listener or real provider is shipped.
