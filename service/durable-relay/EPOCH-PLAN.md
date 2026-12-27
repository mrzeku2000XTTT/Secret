# Secret opaque queue epoch / retention proposals

This additive candidate belongs beside the reviewed standalone SRL2 durable-relay lab. It **does not change SRL2 framing, slot semantics, queue encoding, queue storage, or the default executable**. Rebuilding the legacy entry after this addition yields its previous exact binary. The separate native entry secret.relay_epoch_plan.main consumes only synthetic test roots. It is not an authenticated epoch or task service.

## Scope and bounded plan

A synthetic opaque 32-byte nonzero scope label is carried in the planning catalog. It is an identity-independent namespace discriminator, not proof of identity, authorization, or confidentiality. Epochs are implicit contiguous positive integers: first prospective epoch 1, and after each valid proposal the next candidate epoch is prior plus one. A bounded catalog retains up to 32 closed snapshot witnesses, yielding at most candidate epoch 33. No epoch wrap, garbage collection, slot reuse, actual queue replacement or removal is performed.

A retirement proposal requires the exact expected SHA256 of an existing canonical SRL2 committed image, nonempty slot count, and all slots terminal ACKed. The candidate rejects a busy source, incomplete or corrupt state, wrong scope, stale/future epoch, wrong snapshot hash, duplicate already referenced image, an empty/unacknowledged queue, or a full retained witness set. The source queue is observed under the previously reviewed exclusive native POSIX lock (which refuses pending publication); only read operations occur. The lock closes before opening the distinct planning directory. The catalog uses the same exact-CAS stable replacement and readback adapter, but never writes or deletes source queue files.

SDEPOCH1 is a canonical catalog: eight-byte magic, 32-byte scope, u16 LE witness count, up to 32 fixed 46-byte witnesses (32-byte exact queue image hash, u64 LE queue generation, u16 item count, u32 retained-byte count), then SHA256 integrity checksum. Witness order is implicit epoch order. Parsing checks count/size, generation equals twice the ACKed record count, byte bounds, distinct nonzero image hashes, and checksum. This checksum is integrity only and not a signature.

The persisted proposal catalog records historical **snapshot observations**, not a guarantee every retained generation is still present or an actual switch permit. A review compares the latest closed snapshot's full encoded bytes and scope/epoch to the current proposal. In particular, ordinary SRL2 can continue after a plan because the legacy listener intentionally has no epoch field. If its image changes, review of that earlier proposal refuses. The physical queue lock is not held across the two roots and legacy runtime does not consume this gate. A future integrated cutover requires an authenticated epoch-aware protocol, atomic pinned state/wire activation, and verified retention of every referenced generation before an authorized data reclamation design. A plan by itself grants no task execution, recipient identity, ciphertext authenticity, current transport admission or payment authority.

## Standalone native reproduction

Stage the complete previously reviewed durable-relay source package and these add-only files outside other Blood workspaces. Use installed Blood 0.0.22 and native LLVM/C tools. The separate source ledger includes the previous queue, relay, package, tests, exact reviewed POSIX bridge, and new planning files:

    sha256sum -c EPOCH-SOURCE-SHA256.txt
    blood --db /private/compiler-db check
    blood --db /private/compiler-db lint
    blood --db /private/compiler-db test --engine vm -k epoch --timeout 120
    blood --db /private/compiler-db test --engine native --release --timeout 240
    blood --db /private/compiler-db build secret.relay_epoch_plan.main --release -o /absolute/path/to/epoch-native
    blood --db /private/compiler-db build secret.durable_relay.main --release -o /absolute/path/to/relay-native

Explicit test-only planning CLI: --synthetic-epoch-init PLAN_ROOT SCOPE_HEX; --synthetic-epoch-propose PLAN_ROOT SCOPE_HEX CURRENT_EPOCH QUEUE_ROOT EXPECTED_IMAGE_SHA_HEX; --synthetic-epoch-review PLAN_ROOT SCOPE_HEX CANDIDATE_NEXT_EPOCH QUEUE_ROOT EXPECTED_IMAGE_SHA_HEX. Successful propose/review says SECRET_EPOCH_PLAN_ONLY. No scope or epoch creates authorization. Plan roots must be newly dedicated synthetic /tmp/secret-ivy003-epoch-* directories; existing relay roots in the synthetic /tmp/secret-ivy003-relay-* namespace are read-only observations. Invalid, absent, corrupt or pending catalogs refuse without cleanup. The ordinary SRL2 executable remains unchanged. Only this synthetic verifier should invoke these controls.

Example isolated verifier (substitute locally built paths and source):

    outer=$(readlink /proc/self/ns/net)
    relay_sha=$(sha256sum /absolute/path/to/relay-native | cut -d' ' -f1)
    epoch_sha=$(sha256sum /absolute/path/to/epoch-native | cut -d' ' -f1)
    unshare --user --map-root-user --mount --net --pid --fork --kill-child=KILL \
      sh -c 'mount --make-rprivate / &&
             mount -t tmpfs -o mode=1777,size=128m tmpfs /tmp &&
             python3 -I -B "$1" "$2" "$3" "$4" "$5" "$6"' _ \
      /absolute/path/to/verify_epochs.py /absolute/path/to/relay-native \
      "$relay_sha" /absolute/path/to/epoch-native "$epoch_sha" "$outer"

For real disk process reopen comparison, use a fresh empty mode-0700 ext4-backed directory bind-mounted onto /tmp in the same private namespace instead of the tmpfs mount. The harness verifies the actual dedicated topmost /tmp mount and that only loopback exists. All generated records are deterministic synthetic opaque fixtures, neither actual agent ciphertext nor real credentials. No source roots or runtime captures are published.

## Independent evidence

Two fresh compiler databases: check passes, zero lint findings, two pure epoch VM tests, five native release tests including all three previous relay tests. The standalone epoch executable SHA256 e95011653b4b912f4cb8bbfb3b62d791539e8526d393c43ec7656dd5b48f4f2a reproduced byte-for-byte. The ordinary SRL2 native executable in both builds remains the exact previously reviewed SHA256 6fb784d5157aa8f2e24bae61779221924a8d0629c935ab3bb5bcff5868456cce. The 32-epoch bound, duplicate history and malformed rehashed catalogs were tested in both engines.

Both ext4 and private tmpfs actual native reviews independently recorded 28 distinct planner subprocesses (22 expected refusals), four SRL2 native server instances, eight genuine local loopback requests, and 101 assertions. They reconstruct exactly two independently byte-encoded persistent retirement witnesses and the candidate next epoch (3). They reject wrong scope, stale and future candidate epochs, pending or busy source, empty/live queue, wrong image, identical retired-image replay, corrupt/pending catalog, invalid all-zero scope without lock creation, and review after the ordinary source queue changed. The planner never mutates source files; legacy writes occur explicitly only in the pre-existing relay lab to show unchanged behavior. Restart evidence is fresh planner subprocess reopen and source relay restart, not a hardware-power-failure simulation.

Combined 56 planner subprocesses (44 refusal controls), eight native legacy server starts, 16 local loopback requests, 202 assertions; all synthetic. No deletion, real network, provider, wallet, keys, funds, or actual cutover. Keep this separate from Ivy’s authenticated endpoint and task-effect work.

