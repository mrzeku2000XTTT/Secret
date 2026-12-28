# Secret — independent local roster-template commitment (source proposal)

**DESIGN/CODE PROPOSAL ONLY. NOT COMPILED, TESTED, MERGED OR ACTIVATED.** Prepare the operator's expected roster hash for the already independently verified selected local receipt query. Reuse the existing multi-inbox writer's canonical `roster_bytes` owner, without generating any credential, receiving an actual message, constructing a new store or adding an HTTP/MCP route. The selected query remains unchanged and remote inventory remains disabled.

## Purpose and narrow local interface

The existing multi-inbox setup writes canonical SRAMRC02 roster bytes from an explicitly provisioned local recipient's anchor, configured scope/epoch and supplied canonical slot-wire pins. The selected operator read now accepts an independently known full roster SHA256. An operator should derive this expectation from **independent local provisioning**, not simply hash an untrusted inbox's self-asserted roster and call the result trusted. Otherwise the digest check is only a consistency assertion over caller-chosen bytes.

Proposed standalone mode in the **existing multi-inbox native executable**, not in the query or gateway:

```
--synthetic-receipt-roster-template EXPECTED_ANCHOR_FULL_SHA256_HEX SCOPE_HEX EPOCH SLOT_WIRE_PINS_HEX
```

Input through stdin: exact 136-byte canonical public SECANC03 anchor from independent local configuration, end of file immediately thereafter. No arbitrary filesystem path is accepted or loaded. The expected full-anchor SHA256 is supplied separately by the operator from independent trusted configuration. It is not the trailing unkeyed anchor checksum. Scope is exact lower-case 32-byte hex; epoch canonical positive u64 decimal; slot-wire pin input comprises the same existing 34-byte rows (u16le slot + 32-byte wire hash), encoded as lower-case hex. No extra arguments, no creation of records, credentials, identity or receipt. Exact old slot parser is shared by refactoring the existing init parser into a bounded helper, not copied. Original `roster_bytes` validates the public anchor shape, actual scope/epoch, 1–8 sorted unique nonzero slots in 1..1024, distinct nonzero wire pins and canonical serialization.

The proposed digest is SHA256 of the **complete** canonical SRAMRC02 roster bytes including its trailing unkeyed checksum. It is not the inner checksum that appears as the roster's last 32 bytes. There is no raw serialized roster in stdout. Proposed exact JSON fields: `schema`, syntheticOnly/templateOnly/anchorPinMatched, explicit false provisioningPerformed/receiptVerified/currentAuthority/taskAuthority/delegatedAuthorization/remoteService/settlementEnabled, rosterSha256, rosterBytes, slotCount. No raw anchor, ID, wire pin, receipt, private material or other metadata. The new branch precedes all existing root path parsing, needs only bounded stdin/arguments/stdout, and calls the owner's pure serializer and SHA256. Old init and write/commit/recovery owner branches retain exact existing behavior; no new runtime storage authority is claimed.

Operator procedure, **after verification and separately authorized synthetic setup**:

1. Obtain the already independently configured public recipient anchor and expected entire-anchor digest from trusted local provenance (never use an arbitrary inbox path as its own trust proof). Do not publish these IDs or enter production data into the synthetic mode.
2. Compute expected roster commitment from that exact anchor, scope/epoch and configured wire pins with the proposed template mode.
3. The original independently authorized native multi-init continues to resolve its actual endpoint, check local anchor and create canonical roster using the same owner. The template mode **does not** authorize or perform initialization, and receipt acceptance is unchanged.
4. Pass the independently retained expected complete roster digest to the already verified selected query with its normal exact active local recipient and signed floor checks. A different on-disk roster must refuse. No route activation or new authority from digest equality alone.

Matching a supplied public anchor digest is not a proof it was provisioned or enrolled; a self-consistent different structural anchor and its matching digest can also produce a template, which is only arithmetic over those bytes. This is why the output says anchorPinMatched and templateOnly, not verifiedIdentity or authority. The command is not a capability, credential issuer, signing service, signed registry verification, current state, task authorization, epoch activation or new protocol. Metadata inputs remain privately configured; a same-EUID observer or compromised operator is outside the claim. No real endpoint, private key, synthetic identity generator or restricted V5 fixture was invoked in this proposal.

## Exact base and source checks

Pinned existing public multi owner: Git blob `27125d79f1ad64e34b2a59a7dd7fec30df5da60c`, SHA256 `a4529d5c69d2e6529e16d820cccc1528c4c834d99b04216d3c2e14ce37d0db58` observed on Secret main `81ada6a25ce85b62085d89d96adf720bc2df5c3b`. Current main must retain this exact owner source before applying any overlay. The prior source stage uses all 59 exact earlier synthetic multi-inbox receiver files, not the selected-query stage with its distinct native entry. `PRIOR-RECEIVER-SHA256.txt` pins the exact earlier receiver source only. The source change replaces one file (multi.blood) with a factored slot parser and explicit template mode, adds roster_template.blood and roster_template_tests.blood, preserving 58 prior files exactly.

`overlay.py --verify-only` independently verified all 59 prior receiver source hashes and the three proposed source files, producing a planned 61-file receiver source manifest without creating a stage. Exact original canonical roster encoder, parser, all ledger record/clock validation and native mutation/commit/readback flow, existing path restrictions and multi-init/commit mode dispatch were statically compared and remain byte-identical outside parser factoring and one additional explicitly named branch. `integration-proposal.diff` describes only these staged-owner changes. Do not modify previously published source or historical tests/evidence to pretend the new proposal has been verified.

The independent Python structural vector generator produces four deterministic expected digests and sizes from artificial repeated-byte public-format inputs, with no enrollment, credential, signature, random keys or current authority. Three valid-size canonical roster vectors (one, three with wide epoch, eight slots) and one alternate self-consistent structural anchor demonstrate full-image digest vs inner checksum and why pin provenance matters. `EXPECTED-VECTORS.json` holds independent expected values, **not Blood runtime output**.

## Future verification — all unrun

20 groups explicitly UNRUN in `TEST-MATRIX.json`: ten pure proposed Blood tests for exact digest/size/vector match, full-anchor pin semantics, invalid canonical anchor and roster bounds/ordering, exact template-only JSON; ten actual native acceptance groups to test the explicit mode and stdin/argument refusal, no mutation, earlier untouched legacy multi-inbox lifecycle, and independently precomputed roster hash equivalence against the actual original synthetic setup and selected query. Actual fixtures may be used **only after permission for earlier reviewed synthetic provenance**; no V5 fixture or real account credentials. No native build, VM test, check, lint, runtime execution or actual synthetic state was attempted in this pass.

```
sha256sum -c SOURCE-SHA256.txt
python3 -I -B overlay.py --prior-receiver /reviewed/multi-inbox/receiver --verify-only
# Future permitted independent build:
python3 -I -B overlay.py --prior-receiver /reviewed/multi-inbox/receiver --dest /fresh/source/receiver
# Blood check/lint, VM/native pure template tests and isolated earlier
# permitted synthetic operator setup/query parity follow separately.
```

No new public inventory route, no remote credentials, no provider, no actual chain or payments, no data deletion, no new authority. Any future delegated inventory still needs independently reviewed owner auth, signed delegate policy/revocation, three-root lock and recovery semantics.
