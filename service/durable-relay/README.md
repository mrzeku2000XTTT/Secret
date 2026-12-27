# Secret durable opaque relay — isolated synthetic candidate

This is a **transport-only** candidate for a future Secret durable relay. It does not change the existing memory-only SRL1 service, Ivy's identity and secure task implementation, or any crypto algorithm. The application still must authenticate and decrypt ciphertext, authorize the task, and independently commit an idempotent task effect. This relay sees opaque bytes, does not assert any payload was encrypted or truthful, and grants no security or task-execution authority.

## Protocol and persistence

SRL2 is a distinct local test-only version. One TCP connection accepts one frame: 4-byte SRL2 magic, one-byte operation, reserved zero, slot u16 LE, payload size u32 LE. PUT is op 1 and requires 1–32768 bytes; GET op 2 requires zero bytes; ACK op 3 requires exactly 32 bytes, the SHA256 of the exact previously stored opaque bytes. Replies have one status byte followed by u32 LE length plus optional opaque data.

| Status | Meaning |
|---|---|
| 0 | newly committed PUT/ACK, or pending GET payload |
| 1 | exact duplicate pending PUT |
| 2 | conflicting PUT bytes or ACK digest |
| 3 | no such slot |
| 4 | bad request |
| 5 | bounded capacity exceeded |
| 6 | exact terminal acknowledged record; no GET payload |

An ACK only marks transport receipt; it does not establish recipient identity, success of decryption, execution or the truth of a task. **Any local test client can request or acknowledge a known slot. Never use this laboratory protocol with real secrets or expose it outside an isolated local network.**

Only the native Blood relay logic encodes/decodes state, applies transitions, and handles sockets. Persistence uses precisely the reviewed Ivy V3 POSIX ABI from commit a72c243219fbddede6821f17906a72f6a857fb2d, blob 159ca52304e337ee368212ecf7e9c106da38af7f, SHA256 4b95f78cb7f6bc74665accf91cd7f9e4a1fd6f5c3b35717e00dd07ce1349c6ba, unchanged byte-for-byte. This narrow C bridge provides the OS-specific private directory, exclusive flock, exact CAS, readback, fsync and rename operations. It does not implement queue policy, crypto or protocol. When the shared reviewed native filesystem package lands in Secret main, consolidate this exact bridge into that one dependency rather than maintaining two platform ABI implementations.

The canonical image uses magic SDR2Q001, little-endian u64 generation, u16 row count, u32 aggregate payload byte count, and strictly increasing slot entries (slot u16, ACK byte, payload length u32, opaque payload bytes), followed by SHA256 integrity checksum. Parsing rejects wrong shape, ordering, truncation, malformed flags, total mismatch, invalid generation or checksum. Generation equals count plus acknowledged count. Capacity is 1024 slots, 32KiB per payload and 4MiB aggregate retained bytes; acknowledged records retain exact original opaque bytes to reject conflicting replay, so they still consume capacity and slot identity cannot be reused. There is no reclamation, expiry, unbounded queue, multiple writers or production replay window. Fresh authorized epochs and safe retention policy need separate design.

A successful new PUT or ACK publishes the entire canonical next image under the exact stable prior image and one writer lock, before replying. A failure/unknown commit closes the listener without success; reopen and retry exact bytes. Duplicate/refused requests and GET do not rewrite queue state. Explicit recovery validates the committed image and discards only the bridge's structurally safe, observed pending file, never adopting the temporary candidate. Initial interrupted creation with no committed image is not automatically recovered. Full directory/anchor rollback and hostile same-UID attackers are outside the integrity contract.

## Build and reproduce

Use installed Blood 0.0.22, local Linux native LLVM/Clang and Python 3. The package is standalone; stage this exact source folder outside any unrelated Blood workspace, in a fresh disposable directory. It has no production dependency on the old relay or any unmerged prototype package. The source checksum ledger pins the unchanged platform bridge as well as all queue sources and the independent synthetic test harness.

From that staged folder:

    sha256sum -c SOURCE-SHA256.txt
    blood --db /path/to/private/compiler-db check
    blood --db /path/to/private/compiler-db lint
    blood --db /path/to/private/compiler-db test --engine vm -k canonical --timeout 120
    blood --db /path/to/private/compiler-db test --engine native --release --timeout 240
    blood --db /path/to/private/compiler-db build --release -o /absolute/path/to/relay-native

The VM checks cover small state/canonical integrity cases. The third native test exercises the full 4 MiB capacity and retaining acknowledged payloads. The large case is not claimed VM-tested. The actual network test requires a fresh user/network/PID/mount namespace, loopback only, and dedicated synthetic /tmp. No actual provider connection. All payloads are deterministic opaque byte fixtures, not live ciphertext or keys.

    outer=$(readlink /proc/self/ns/net)
    digest=$(sha256sum /absolute/path/to/relay-native | cut -d' ' -f1)
    unshare --user --map-root-user --mount --net --pid --fork --kill-child=KILL \
      sh -c 'mount --make-rprivate / &&
             mount -t tmpfs -o mode=1777,size=256m tmpfs /tmp &&
             python3 -I -B "$1" "$2" "$3" "$4"' _ \
      /absolute/path/to/verify_queue.py /absolute/path/to/relay-native "$digest" "$outer"

For a separate actual disk-backed comparison, prepare a **new empty mode-0700 directory on ext4** and bind mount only that new test directory to /tmp inside the same private namespace in place of the tmpfs mount. The test deliberately leaves only synthetic test records in that disk directory for local audit; do not include it in source or use it for production. Both modes require topmost /tmp to be a dedicated mount and only loopback present. Do not run against real existing Secret roots.

The executable accepts only direct dedicated paths under /tmp/secret-ivy003-relay-*. Explicit lab flags are --synthetic-relay-init ROOT, --synthetic-relay-serve ROOT, --synthetic-relay-recover ROOT, --synthetic-relay-hold-put ROOT and --synthetic-relay-hold-ack ROOT. Hold flags are **test-only** crash barriers after the stable state replacement/readback and before response; they intentionally do not issue success even if allowed to time out.

## Verified independent scope

Check passes, zero lint findings, two VM checks, three native release checks, repeated with a fresh compiler DB. Both native builds are byte-identical: SHA256 6fb784d5157aa8f2e24bae61779221924a8d0629c935ab3bb5bcff5868456cce.

The independent Python oracle launched six separate native server instances and 36 separate client processes per filesystem mode, with actual loopback messages. In each mode, two real SIGKILLs hit the postcommit/pre-response barrier (PUT and ACK respectively). The replacement server received retry attempts from freshly launched clients, returned pending or terminal status with the same stored bytes, and matched an independently built exact queue image. Across ext4 and tmpfs final reruns: 12 server launches, 72 client processes, 252 individual assertions, four actual postcommit SIGKILLs. Final image in both modes: generation 5; three slots, two marked ACKed, one pending. Exclusive second writer, wrong digest, stale/conflicting retry, malformed and missing routes, symlink and corrupt state, explicit uncommitted temporary-file refusal/discard and exact unchanged committed bytes all checked. These are native process-crash results on two filesystems, not hardware-power-loss or production-security certification.

Ivy SECRET-IVY-004 owns authenticated endpoint/task effect integration. This candidate is deliberately independent of that assignment and must not be used as an authorization or plaintext service. No public network, real provider, actual wallet, live Kaspa anchor, or funds.


Architect independently rebuilt the exact package (same native binary SHA)
and repeated both ext4 and private tmpfs runs. Both complete sanitized
receipts matched the worker byte-for-byte; aggregate 252 assertions,
72 separate clients, 12 actual server starts, four real lost-response
crash cases. No authorization or real ciphertext introduced.
