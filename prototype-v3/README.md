# SECRET-IVY-003: independent synthetic endpoints

This is the separate Secret engineering candidate based on reviewed PR2
`aa10288afe323b7976c13b4a12cc111e186a80e1` and architect main
`d8aa7793e6875959e44d83db1589289360ef6219`. It does not modify BLOOD-KASPA,
Secret main, or the previous prototype. It is a local Linux synthetic lab,
not a production agent platform or wallet. Blood 0.0.22 and the pinned,
reviewed system libsodium provider implement the native cryptographic boundary.

## Implementation

The trusted synthetic coordinator creates separate random workspace/admin
and three independent Ed25519 identities, plus four directional pair keys
bound to the exact sender/recipient public keys and generations. Each
endpoint stores only its own signing credential and pair secrets in its
own mode-0700 root. Ordinary commands derive identity from the independently
installed public-only `endpoint.anchor`, not a caller-selected role.
A valid peer's endpoint.state cannot establish another endpoint's identity.
The admin has a separate public-only `admin.anchor` and private state, and
routine issuance reads only public request and anchor files. Admin-assisted
initial provision/rotation sees generated synthetic credentials in RAM;
there is no persisted all-agent key collection, production key negotiation,
forward secrecy or secure key-vault claim.

An endpoint's one atomically replaced `endpoint.state` includes opaque local
provision, exact signed registry history, highest authenticated required
revision/pin, last signed historical freshness ticket, pending action/slot
challenge, encrypted journal with historical authorization pins, checked
clock anchor, and optional private receipt-batch witness. A checksum detects
corruption, not malicious whole-root rollback. Before every effect, obtain
an admin-signed freshness ticket (workspace/member/genesis/current revision,
pin and challenge, maximum 60 seconds), persist expect, install exact signed
history and check actual current credential and directional pair scope.
Replay independently validates recorded rows under the historical pins but
does not confer current authority. Duplicate/retry also needs fresh current
authorization; event, challenge consumption, and clock are one CAS before
ciphertext export/ACK. Postcommit retry reuses the exact encrypted wire.

Sequential issuance reads public target request under shared read lock,
closes, signs and commits issuer clock under admin lock, closes, reopens
target and rechecks the exact public request/anchor. Valid signed newer
delivered freshness cannot be overwritten by a late old issuer. Known
newer required pin blocks old history. A still uninstalled learned floor
must be installed exactly before a further higher revision is accepted;
a missing/expired prior revision can leave the endpoint blocked. Remote
withheld revocation is not instantly observable: earlier valid tickets can
remain usable until they expire or a newer authentic floor is received.
Trusted local rotation invalidates all known pending challenges, rechecks
clock under each exclusive CAS and writes admin history last. Multi-root
initial provision and rotation are **not** atomic across roots; partial
failure can strand roots and needs operator recovery. No automated rollback
or re-enrollment. Revoked roles can learn signed registry revisions and
reauthenticate prior history, but cannot perform new or duplicate live effects
once the current authority rejects them.

Status uses the existing read-only shared lock, never creates a missing lock
or deletes a pending temp. Explicit recover verifies local identity, signed
history, and checked clock before cleaning only the observed safe physical
pending file. Status and recover exist for admin as well as endpoint roots.
OS permissions are trusted; the lab does not protect a compromised same-UID
owner or entire root rollback, hardware power loss or host reboot.

The fixed eight-message synthetic hash assignment/accept/delegate/result/
receipt scenario does not execute arbitrary instructions. It transfers
encrypted messages through dot's unchanged **actual** SRL1 relay in an
isolated loopback namespace using the reviewer harness. The endpoint itself
has no network effects. Two authenticated receipt payloads feed dot's
unchanged receipt tree; fresh private random domain and leaf salts are kept
inside the private state, reverified on cold reopen. Repeat of the exact
same receipt roster reuses the same root. Only root/count/proof count are
reported; anchor is always **mock/unconfirmed**. Merkle membership is not
proof of task truth or Kaspa inclusion.

## Reproduce

Use the existing installed Blood 0.0.22 compiler, Linux native C/LLVM
toolchain and libsodium 1.0.18 (the same reviewed PR2 dependency), with the
workspace root here. `V3-NATIVE-SOURCE-SHA256SUMS` pins exactly the 48 build
inputs. Verify with `sha256sum -c V3-NATIVE-SOURCE-SHA256SUMS`.
Run `blood check endpoint-v3`, `blood lint endpoint-v3`, and
`blood build secret.endpoint_v3.main --release -o /tmp/secret-v3-native`.
The final release reproduced byte-for-byte twice:
`56df5986eacda91430d1b2c8d1f7cfcf9e0aa3a1282af640fab54bde222b5279`.

For an actual relay test build dot's existing `secret_relay` package
from **Secret main at d8aa7793e6875959e44d83db1589289360ef6219**,
`service/relay`, not a different server. The exact unchanged
source and original receipt tree are pinned in `DOT-SERVICE-PINS.json`.
Its reproduced native SHA:
`00adbfe80abd629d34adece8fccf986ef63606010495f6e05fed3c086b6d9fe7`.
The receipt-batch package in this candidate is an exact copy of that
commit's existing `service/receipts`; no new server or tree algorithm.

Local CLI (create four **independent**, empty, existing mode0700 roots with
direct /tmp/secret-ivy003-* leaf names, not nested paths):

- `B --synthetic-endpoint-v3-provision-lab ADMIN SENDER RECIPIENT WORKER NOW`
- `B --synthetic-endpoint-v3-lab ROOT challenge-send N NOW`
  or challenge-receive N / challenge-batch -
- `B --synthetic-endpoint-v3-admin-lab ADMIN TARGET_ROOT issue NOW`
- `B --synthetic-endpoint-v3-lab ROOT expect - NOW`, then install -,
  then send N / receive N / batch -
- Endpoint status - / recover -; administrator
  `B --synthetic-endpoint-v3-admin-lab ADMIN - status NOW` or recover.
- Administrator revoke: `B --synthetic-endpoint-v3-admin-lab ADMIN ROLE revoke NOW`.
- Trusted rotation:
  `B --synthetic-endpoint-v3-rotate-lab ADMIN SENDER RECIPIENT WORKER ROLE NOW`.
- Corresponding -runtime flags omit NOW entirely, use real checked
  same-boot host time; deterministic lab-only hold commands are not allowed
  in runtime mode.

The independent review harness `review-v3/run_relay_v3.py` accepts the exact
native binary, binary SHA, exact relay binary, outer network namespace ID and
--mode lab or runtime; runs in its own OS network namespace. It generates only
synthetic disposable roots. Do not retain private test state for publication.
Component and independent negative controls are in provision, registry-v3,
durable, and review-v3. Earlier V2 receipts remain in reviewed PR2; results
are not claimed anew by copying previously reviewed dependencies.

## Verification, limits and review

Final exact binary: 180 lab process calls / 1,376 assertions; actual dot
relay: 21 connections, 8 signed encrypted wire messages, 16 independently
decoded cold encrypted journal entries (4/8/4), 27 verified freshness
challenges, 2 signed receipts and exact persisted two-receipt batch root.
Two actual postcommit SIGKILL send/receive lost-result cases recover exactly.
Corrected native rotation cancels a formerly valid known pending ticket
and accepts only a new signed revision. Stale/missing/old-generation and
revoked local/remote requests refuse. Missing/corrupt/foreign root anchor and
copied valid donor state refuse without mutation. Lab privacy scanner found
zero occurrences of 100 known sensitive patterns in 458 scanned public blobs.
Timing is local sequential only, median 2.637 ms per process, not a
production throughput measurement.

Independent signed fork regression: 29 actual process calls, 9 expected
refusals, 230 assertions; previously learned uninstalled floor cannot be
erased by conflicting history, even an honest higher skipped revision
is blocked; exact prior history then permits advance. Durable component:
VM/native 3/3; 25 actual native groups plus one unmapped foreign-UID
skip, including four genuine process-kills. Separate exact-release admin
recovery: 9 groups/23 calls. Independent provisioning native 8/8 with
actual libsodium comparator, registry native 6/6 and pure VM 1/1. Native-only
crypto VM and external privacy refusals are documented, not called VM parity.

All evidence is synthetic and bounded. No actual provider, wallet, funds,
public network, real key, production authentication, deployed API, live
Kaspa anchor, global rollback or production readiness claim. No change to
the Blood node, no merge and no new verified percentage.

The real host-clock runtime independently passed 111 native process calls,
908 assertions, 19 actual relay connections, eight encrypted messages,
16 verified cold journal entries, 19 authenticated freshness tickets, two
signed receipts and the persisted batch root/repeat. The runtime accepts no
caller timestamp. 294 public blobs scanned for 83 known sensitive patterns
had zero hits. Median 2.278 ms per process in this isolated sequential test.
Combined final lab/runtime: 291 actual calls, 2,284 assertions, 40 isolated
relay connections, 16 encrypted messages, 32 authenticated journal entries,
four signed receipts, 46 signed freshness challenges, two mock batches and
two actual lab crash cases. Do not extrapolate this to production scale.

The architect's separate `service/tasks` typed-task codec is not integrated
by this candidate; the bounded native exercise uses the fixed reviewed
synthetic payloads. Arbitrary task data, execution permissions, actual
provider adapters, and the authenticated UI/service connection require a
separate reviewed integration.

Additional independent exact-release controls: nine mode/role substitution
refusals preserved all eight private root inventories. Eight issuer checks
in 15 actual native calls verified wrong-role refusal, authentic but wrong
challenge refusal, public-only issuance without endpoint private state,
and signed delayed-revision downgrade refusal both with same and changed
challenge. A legitimate latest history subsequently installed. These
are separate review groups, not inflations to the 291 lab/runtime count.
