# Independent V3 signed registry floor/equivocation regression

Scope: SECRET-IVY-003 local synthetic authority review. No aggregate build, repository edit, external peer/provider, production credential or funds. `review.py` is a standalone actual-process test helper, not a source-level claim of native success; only run against the coordinator-approved exact aggregate binary, in a separately isolated network namespace. It uses direct temporary mode0700 roots allowed by the durable bridge, and cleans only its own test roots.

## Source review before actual-process verification

- Reviewed runtime SHA256 `94dfbde4eee603c07e286f3f5c4aaafc38d9e962b3b1ef4ebaaaf23de78c3761`: `expect` authenticates the challenge-bound administrator ticket, enforces monotone expected revision/pin, and refuses increasing the revision while the previously learned required floor is not installed. `install` validates signed chain and exact expected pin and compares all installed-prefix commitments. `exact_current` requires equal installed and required revision/pin and re-verifies the ticket against the pending local challenge and fresh checked tick.
- Reviewed state SHA256 `04caf1283a0022b8e4f499429e2bcd62f45f945ccafc03911e7a5624cecad329`: separately pinned endpoint.anchor read before private state parse; private provision is decoded against exact external anchor pins, registry full history revalidated, signed floor independently reauthenticated even if its challenge was consumed/expired, anchor equality checked on save. A valid other endpoint's state alone cannot rebind the current root. A hostile rollback of the *entire* trusted root remains unsupported.
- Initial pre-signing finding: matching local role, current key/peer pair and active flags alone do not enforce scoped permission before creating a receipt signature or new envelope. The latest reviewed role SHA256 `6e20882519a1197ae311f5a805b0def2d8bdb78b532af2d8677b9bf4d7e362b7` now explicitly checks actual current signed scopes before either action, equivalent to V2 policy: kind1/6/7 offer permission on sender/work permission on recipient; kind2/3/4/5 work on sender/offer on recipient; all others refused. The later live envelope authorization is still required. Status `roleActive` and `localCredentialMatches` describe the installed roster, not new current permission; behind required revision, `installedMatchesRequired=false` blocks delivery.

## Regression design

Use actual freshly provisioned native synthetic admin/root and independently reconstruct two genuinely correct admin-signed histories from its original signed genesis. Signatures are actual Ed25519 through Python cryptography from *this run's synthetic administrator seed*, verified by the existing independent parser. A2 revokes worker, B2 revokes recipient, both correct terminal tombstones (same pubkey, generation+1, scope0, remove involved pairs). Honest A3/A4 extend A2 with no state change other than signed revision and link; conflicting B3 extends B2. The helper signs synthetic challenge-bound freshness tickets for the actual pending local challenge, verifying every packet independently. B2 and B3 have valid administrator signatures, so these are equivocation controls, not merely invalid-signature tests.

1. Learn A2's signed current expected pin without its history; verify installed1/required2 and deny old delivery and install of genesis.
2. Refuse B2 (same revision fork), B3 (higher incompatible fork), and even honest A3 while A2 remains uninstalled. Check all files/path/mode/inode/mtime hashes unchanged on each refusal, with ingress written before snapshot.
3. Install exact A2 while retaining the previously learned floor. Disposable owned duplicate of this synthetic A2 endpoint receives B3's valid latest ticket. The required floor can advance once A2 is installed but B3 history cannot replace the authenticated A2 prefix; subsequent send, same-rev A3, and higher A4 while B3 uninstalled are refused. Status still reflects installed A2/required B3 and signed floor.
4. On original A2 endpoint install honest A3 and perform exactly one new authorized local synthetic offer. No live network, relay or user messages. Result contains only counts, booleans, approved binary SHA and control labels, never generated secret keys, arbitrary files, root paths, signed tickets, wire bytes or private digests.

This is intentionally conservative about liveness: if an administrator has advanced honestly beyond a learned but uninstalled floor, or stops serving a fresh exact old-floor ticket/history, a legitimate higher update is blocked until the exact earlier floor is installed. If an administrator equivocates after an installed floor, learning an incompatible signed successor can produce a fail-closed deadlock. Do not present this as real-time remote revocation knowledge, availability guarantee or complete-root rollback immunity. A future explicit bound extension proof could validate the exact earlier uninstalled floor commitment at its revision within a fully authenticated later history *before* atomically advancing (requiring separate review; not implemented).

Run from checkout only after coordinator provides candidate binary and exact SHA:

```bash
outer=$(readlink /proc/self/ns/net)
unshare --user --map-root-user --net --pid --fork --kill-child=KILL \
  python3 registry-floor-review/review.py /path/to/approved-v3-binary <sha256> \
  --outer-net "$outer" --output registry-floor-review/VERIFICATION.json
```

## Actual independent native outcome

Executed the coordinator-approved revised native endpoint release SHA256 `56df5986eacda91430d1b2c8d1f7cfcf9e0aa3a1282af640fab54bde222b5279` in a separate OS network namespace. **29 process calls, 9 expected refusals, 230 assertions passed.** Actual administrator signatures were created independently from the run's new synthetic local administrator seed, and every branch/ticket was canonically verified before delivery. All nine refusal controls preserved complete physical inventory (including inode, mode, mtime and content digests). The exact A2/A3 continuation installed and sent one new authorized synthetic local message. A clone that learned incompatible B3 could neither install the fork nor deliver/skip the uninstalled floor. The owned direct temporary roots were all removed. No secret values or raw packets in the sanitized `VERIFICATION.json` receipt. No conclusion about real network, providers, production identity, or complete-root rollback protection. 

