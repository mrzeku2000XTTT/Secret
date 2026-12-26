# SECRET-IVY-002 integrated clock, trust, and delivery QA

Scope: local synthetic application release, separately built by the architect; this lane ran only the actual native binary via its public CLI and private test roots in isolated OS network namespaces. No broad rebuild.

## Captured defect and corrected regression

The first integrated binary SHA-256 d19ed9269dbd24eb873d1b431488dedf3a67e3d093643cef0eea9d884c56b6ce successfully stopped at the stage-2 afterWorkspaceIntent crash barrier. Its physical workspace correctly recorded a 32-byte old role digest and a 32-byte planned next digest; the old digest exactly matched the unchanged role file. Both cold sender status and explicit admin recover then refused with Trust, exit 2. All six regular files were unchanged.

Source inspection identified the exact boundary bug: parse_trust took the next pin from the complete 64-byte old+next span instead of the next 32 bytes. The subsequent strict canonical serializer refused the 64-byte value. See AGGREGATE-BLOCKER.json; old source SHA a4f83d055e80d0b5ec1203d6dbcbb8e2fd8e6a4bab60a413d7713d67dd99044b. No earlier binary recovery claim.

Corrected source SHA 1ce775637f8cc8256603726a7b7da9c684e823073147dbd4aad8d7752da62db1 uses the exact separate 32-byte slice. Corrected binary SHA-256 b593ed047dc2f5b757601b45ba80ab91bc642cafd5b481e121347a074e592c5d now reads the exact retained pending root and reports pendingOldNoTaskEffect without modifying any bytes. Recovery on a byte-identical disposable clone clears only the abandoned intent, preserves the already advanced workspace clock and old role digest, and permits an exact subsequent retry to create one durable outgoing event. Original retained failure snapshot is unchanged.

## Actual corrected-matrix result

**129 separate native process calls completed with 40 recorded outcomes:** 17 scenario groups, 22 named negative controls and one exact retained-before-fix regression. These counts are reported as structured outcome rows, not 40 independent builds or 40 unique cryptographic proofs.

- Whole older role journal substituted; actual unrelated role mismatch refused. Pending recovery and pending status both refuse a valid but older unrelated role journal, even though another role is the pending actor.
- Checksum-valid malformed intents with wrong old digest, identical old/new, illegal role, zero new digest; physically present third digest not matching old/new; all refused with no file-byte/mode change.
- Role anchor with canonical-looking Lab tag but invalid zero second, even with matching recalculated local role SHA pin, refused. Lab/runtime mode substitution, caller timestamp injection into runtime, runtime use of lab hold commands, and altered persisted boot discriminator refused. No actual time or boot changed.
- Cross-role clock rollback below the workspace time refused despite inactive role's older anchor. Native host mode initialized and advanced through separate actual process calls with identical boot/origin, increasing BOOTTIME brackets and nondecreasing wall timestamps, plus exact role/workspace ledger matching.
- Exact old accepted encrypted packet can be reconstructed in historical logged state after sender revocation but cannot be received again live or republished by revoked sender.
- Four actual application-level **send** crash holds: before workspace intent, after durable workspace intent, after role journal, after workspace finalize. Force-stop only the disposable local lab process after its actual barrier. No relay file before those barriers. Pending status is read-only and correctly reports old/new; normal mutations while pending, stale-clock recovery, and invalid unrelated role recovery refuse. Explicit admin recover either aborts the uncommitted role intent or finalizes the already-written exact role digest without rewinding workspace time. Retrying before role commit produces one new wire; retrying after role commit publishes exactly the wire already persisted. Receiver applies once and exact repeat remains duplicate without additional effect. All three physical role digests match workspace pins after settlement. This lane does not claim standalone filesystem power-loss certification or separately exercise every receive crash barrier.
- Report includes 12 synthetic lab-only physical state maps; native actual host anchors, boot identifiers, host timestamps and hash values derived from real host anchor records are never retained in this report.

Read-only status and recover decisions are tested on the public CLI, not a helper-only simulation. No old-package manifest was overwritten; source review remains separately frozen under SHA256SUMS.

## Reproduction and scope

Use the exact corrected release from the independently pinned build, then run:

```
python3 aggregate_review.py /path/to/corrected-native-agent
```

Optional `--retained-pending` with the original isolated stage-2 pre-fix fixture also runs the exact retained regression and preserves the source root. Without it, the independent matrix still exercises all four barriers and malformed controls. The retained case in this report is genuine old-binary output, not a fabricated replacement.

No actual OS reboot, clock modification, external time server, public peer, network transaction, production identity, real wallet, or funds. Native runtime trust is limited to the same local OS boot and cooperative locked persisted state. Joint rollback of the entire valid workspace (trust ledger and all matching role images) by a privileged local attacker is **not protected**; the native status explicitly reports false and the harness asserts that field. The single-role mismatch tests prove detection against the current workspace digest binding, not globally tamper-proof storage. Human-reviewed time reinitialization, full M3/reboot/power-loss/scale qualification, production keys and external services remain separate design gates.
