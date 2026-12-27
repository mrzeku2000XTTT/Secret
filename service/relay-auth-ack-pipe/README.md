# Secret: independently authenticated local transport receipt pipe

This is a private synthetic one-slot integration of the previously verified native authenticated ACK owner and the separately provisioned Ivy V3 recipient. It is a real direct process-to-process pipe, not an HTTP/MCP endpoint, public listener, actual provider connection, messaging-service deployment, or task execution. It leaves the original Ivy encrypted envelope, provisioning, registry, task store and other Secret entry points unchanged.

## Local roles and guarantees

1. The previously verified one-slot owner bootstrap and issue commands pin the signed registry and local pending ciphertext, scope/epoch/slot, durable clock, and random owner challenge before an offer can be exported.
2. A **separately configured local recipient route**, initialized before any data frame is read, pins the recipient's independently provisioned public anchor plus expected scope/epoch/slot and exact encrypted wire SHA256. The root and endpoint are explicit local trusted operator configuration, not chosen by a peer frame. The dedicated mode-0700 route root is separate from the actual recipient's private endpoint root and from the owner relay. Existing reviewed native filesystem bridges enforce dedicated path prefix, permissions, lock, exact CAS, fsync/rename. The route cannot be overwritten by a second bootstrap.
3. The native owner offer process opens the already issued state read-only and emits the exact opaque wire and associated challenge/floor/time window into a bounded binary stdio frame. It refuses unopened, terminal, expired or corrupt state. The independent synthetic owner-signed freshness ticket is supplied to the recipient by the test supervisor, not accepted as an arbitrary local route/bootstrap authority.
4. The native recipient process reads the bounded frame, reopens its own locally provisioned endpoint **read-only**, derives a current checked runtime tick against its persisted clock, and requires installed registry state to match its independently observed signed floor. It checks the configured route, exact ciphertext, local identity, signed owner ticket/challenge/window, active member and directional pair generation, verifies the original sender signature and opens the original AEAD ciphertext using its own provisioned key, validates local original V3 authorization and canonical typed plaintext. It signs only the prior reviewed transport ACK commitment using its local provisioned receiver key. The signing process never writes a task record, changes endpoint state, exposes plaintext or returns keys. The staged read-only accessor reuses the exact V3 canonical state parser and checked runtime clock; no new encryption implementation.
5. The recipient returns the exact public signed ticket and receiver signature over stdout. A separate owner ACK process consumes that frame via stdin and invokes the prior native verified ACK/atomic CAS transition; it cannot consume a public ciphertext digest as authority. A real process kill after stable commit but before any success reply leaves the exact receipt and terminal queue recoverable. A cold same-proof retry is deterministic and does not duplicate effects or writes; new locally observed signed registry history invalidates old proof use.

The direct test pipeline joins three separate native processes with OS pipe file descriptors: owner offer stdout → recipient prove stdin → owner accept stdin. Recipient ticket and its private endpoint path are local setup args; no raw sender/receiver keys, task plaintext or Python signing oracle enter this pipeline. The independent Python oracle only generates ephemeral synthetic owner freshness, checks the genuine native sender wire and verifies the recipient public signature separately. Malformed authenticated payloads are generated only as negative test fixtures. No public networking or on-chain action is performed.

### Frames

- Offer SRAREQ01: magic 8, scope 32, epoch u64 LE, slot u16 LE, issued u64 LE, expiry u64 LE, challenge 32, revision u64 LE, registry pin 32, wire length u32 LE, 1–32,768 wire bytes, SHA256 checksum 32. Maximum 32,942 bytes; strict EOF/length/no trailing bytes.
- Proof SRARSP01: magic 8, owner signed ticket 224, recipient signature 64, SHA256 checksum 32; exactly 328 bytes.
- Route SRARTE01: magic 8, original canonical public anchor 136, scope 32, epoch u64 LE, slot u16 LE, exact wire SHA256 32, image checksum 32; exactly 250 bytes. Hashes are corruption checks, never authenticating signatures or a substitute for the separately trusted configuration/lineage.

Only a single configured opaque envelope, same route and local synthetic roles are accepted; this is not a generic signing service. No recipient durable inbox, nonce/sequence history, task effects, arbitrary identities, task execution, provider integration, network route activation, multi-slot authenticated queue, actual global revocation, or power-loss/hostile-EUID/whole-root rollback certification. Recipient proof is a read-only transport observation of verified/decrypted ciphertext, not proof of task completion, independent recipient ledger commit or current Kaspa authority. Read-only recipient operations do not advance its persisted clock; both sides must independently observe revocation. The original untrusted SRL2 hash ACK is not an authenticated alternative.

## Reproduction

The source-only staging checks all 18 exact prior owner and 47 exact recipient V3/V4 source files against the fixed reviewed Ivy PR6 manifest, four prior authenticated ACK source files, exact queue/bridge/verifier, and five new Blood sources. The original prior CLI source is copied byte-exact except for removing its root main definition in the isolated owner build; all validation and storage functions remain unchanged. The new owner pipe root calls only the checked prior owner state and atomic commit. Recipient source stages an extra single read-only accessor, retaining the original Ivy runtime and packages. No upstream branch edit or operational private state is staged.

    sha256sum -c SOURCE-SHA256.txt
    python3 -I -B stage.py --gateway /assembled/PR6 --gateway-manifest /PR6/prototype-v4/gateway-source.sha256 \
      --relay-source /reviewed/service/durable-relay --ack-source /reviewed/service/relay-ack-review \
      --prior-source /reviewed/service/relay-auth-ack-lab --dest /private/new-pipe-workspace

In each new workspace and using separate compiler database paths, with Blood 0.0.22 offline:

    cd /private/new-pipe-workspace/owner
    blood --db /private/compiler-owner check auth-ack-lab
    blood --db /private/compiler-owner lint auth-ack-lab
    blood --db /private/compiler-owner build secret.relay_auth_lab.main --release -o /private/owner-pipe-native

    cd /private/new-pipe-workspace/receiver
    blood --db /private/compiler-receiver check receipt-pipe
    blood --db /private/compiler-receiver lint receipt-pipe
    blood --db /private/compiler-receiver build secret.receipt_pipe.main --release -o /private/receiver-pipe-native

Stage source check deliberately requires a fresh destination. Existing original one-slot control native binary SHA256 c2bac7566ff916e7ead8aa846d6d82bbf1cedabca429ddd900bef1a1afd65025; existing reviewed synthetic V3 fixture SHA256 86e24ca2dcb55485bb5f3480cee07b7d42992e91d7260d1a22abdb942fa02eae; reviewed sealer SHA256 6d6e205794a4f26ab76126ff8b012251ebf46f5c1c4632a5e0e6aa9146c90bdb. Prepare the exact PR6 synthetic process QA inputs using its already reviewed fixture assembly procedure. All synthetic identities are created at runtime inside the private mount. No actual provider or wallet credentials. Use fresh namespace, no external network:

    outer=$(readlink /proc/self/ns/net)
    unshare --user --map-root-user --mount --net --pid --fork --kill-child=KILL \
      sh -c 'mount --make-rprivate / && mount -t tmpfs -o mode=1777,size=512m tmpfs /tmp &&
      python3 -B "$1" --owner "$2" --receiver "$3" --control "$4" --fixture "$5" --sealer "$6" --qa-dir "$7" \
      --owner-sha "$8" --receiver-sha "$9" --outer "${10}"' _ \
      /absolute/verify_pipe.py /private/owner-pipe-native /private/receiver-pipe-native \
      /private/auth-ack-native /private/endpoint-v4-fixture-native /private/sealer-native \
      /private/assembled/PR6/gateway/prototype-v4/process-qa-resume \
      558e4859fd9044b505be457a3808d2ca4b680802111ee4e3f82512ad4ac11822 \
      6507781cddfe7cbf90dafad7141c53c01eaa07d3f63942c8e871b462bdb291ef "$outer"

For actual ext4 coverage bind-mount a new private EUID-owned mode-0700 ext4 directory over /tmp rather than creating tmpfs; no arbitrary files or credentials. Publish only sanitized aggregate receipt, not runtime images/proofs/keys/opaque wires.

## Verified result

Two fresh builds with separate workspaces and compiler databases yielded byte-identical owner SHA256 558e4859fd9044b505be457a3808d2ca4b680802111ee4e3f82512ad4ac11822 and recipient SHA256 6507781cddfe7cbf90dafad7141c53c01eaa07d3f63942c8e871b462bdb291ef; both passed Blood check and zero lint findings twice. Actual private ext4 and tmpfs each passed 41 independent assertion groups, 16 native owner, 32 independent native recipient, 9 native prior control and 1 native sealer calls, two direct three-process pipelines and one genuine lost-response SIGKILL. Across both: 82 assertion groups, 116 listed native subprocesses, four direct process pipelines and two true post-commit process kills. Additional genuine V3 fixture processes create/observe/install independently signed registry state. Tests include proof/ciphertext/route/floor/challenge mismatch, tampered signed freshness, wrong local identity, expired valid freshness, new locally observed signed floor, malicious authenticated malformed plaintext, oversized/trailing/truncated frames, bad encrypted signature despite matching configured pin and public hash substitution. No recipient route or private endpoint effects and no secret material persisted in relay or route roots. Exact aggregate observations in VERIFICATION.json.
