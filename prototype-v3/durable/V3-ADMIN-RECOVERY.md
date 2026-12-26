# SECRET-IVY-003 supplemental actual administrator recovery

This is the independent narrow administrator-side integration regression
against exact corrected native endpoint release
`56df5986eacda91430d1b2c8d1f7cfcf9e0aa3a1282af640fab54bde222b5279`.
The previously frozen standalone durable primitive manifest remains
unchanged. This is not the separate endpoint/relay integration harness,
nor a coordinator-wide recovery certification.

## Observed result

All **9/9 groups, 23 actual native process calls** passed in a fresh
isolated network namespace. Two genuine, independently generated
synthetic workspaces each had its own admin and three endpoint roots.
The runner validated EUID1000, exact private root0700 and regular
single-link files0600. It compared private bytes, names, sizes, inode,
ownership, mode, link count and mtime/ctime in memory only; no private
keys, raw state, private-state hashes, signed packets or task data are
included in the receipt.

The synthetic safe pending marker was deliberately created for this
regression; **it is not a simulated or claimed administrator crash**.
Actual stable-write SIGKILL testing is separately recorded in the earlier
standalone primitive receipt.

| Actual native operation | Verified observation |
|---|---|
| Admin status with physical safe pending | Same public history pin and revision; all names, bytes and checked metadata including pending preserved |
| Issue with genuine same-workspace target challenge; revoke | Both refused while pending; no freshness/history export, no revision advance, admin and target unchanged |
| Recover using earlier lab time or wrong mode | Refused without any physical change |
| Explicit valid admin recover | Removed only safe pending; original admin records and other roots unchanged; no signing or registry revision advance during cleanup; fresh status exact, repeated recover no-op |
| Missing admin anchor, independent genuine foreign anchor, independent genuine foreign state, or missing lock | Status and explicit recover each refused; pending preserved, no lock re-created |
| Actual endpoint root presented as an administrator root | Status and recovery refused, pending unchanged |

The actual native admin state was unchanged after successful recovery.
No message delivery or settlement was made, and both before/after
loopback-only network counters remained zero. No current authority,
production key or security, hostile whole-root rollback, immediate
revocation across unavailable peers, or hardware power-loss claim.

## Reproduce

From the private source tree with the exact pinned executable:

```sh
unshare --user --map-current-user --net python verify_v3_admin_recovery.py \
  --binary /private/endpoint-native-rotation \
  --out /private/admin-recovery-verification.json
```

The independent script asserts the exact binary SHA before any process
call; it makes and removes only tracked, direct v3-prefixed disposable
roots. No user or prior test root is used.

- Runner SHA256: `830c386329cb3c27a8b0248707724884fe92a1415aa0dfa95abd13f15639cedc`
- Actual sanitized receipt SHA256:
  `577753addd5970098f9eb75bb489d8a5a86e2582b01aaae5e04e6e2fa89715c4`
