#!/usr/bin/env python3
"""Future check of sanitized aggregate receipt only; no native execution,
private fixture, proof contents, key/capability or source mutation."""
import argparse,json
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument("--receipt",type=Path,required=True);p.add_argument("--filesystem",choices=["tmpfs","ext4"],required=True)
p.add_argument("--expected",type=Path,default=Path(__file__).with_name("EXPECTED-COUNTS.json"))
a=p.parse_args()
assert __debug__
x=json.loads(a.receipt.read_text()); e=json.loads(a.expected.read_text())["perFilesystem"]
assert x["filesystem"]==a.filesystem
assert x["assertionGroups"]==e["assertionGroups"]==len(x["checks"])
assert len(set(x["checks"]))==len(x["checks"])
assert x["processCounts"]["query"]==e["nativeQueryCalls"]
assert {k:v for k,v in x["processCounts"].items() if k!="query"}==e["otherListedNativeFixtureProcesses"]
assert x["legacyQueryCalls"]==e["legacyQueryCalls"]
assert x["legacySuccessfulQueries"]==e["legacySuccessfulQueries"]
assert x["selectedNativeQueryCounts"]==e["selectedNativeQueryCounts"]
assert x["batchNativeQueryCounts"]==e["batchNativeQueryCounts"]
assert x["batchSuccessfulQueries"]==e["batchNativeQueryCounts"]["success"]
assert x["selectedSuccessfulQueries"]==e["selectedNativeQueryCounts"]["success"]
assert x["successfulNativeQueries"]==e["successfulNativeQueries"]
for k in ("actualLocalRecipientRevocationRefused","exactIndependentHistoricalReceiptSignatureAndMembershipOracle","exactPublicMetadataHashOracle","selectedByteExactOracle","historicalCurrentDistinction","readOnlyNoMutation"):
 assert x[k] is True
for k in ("externalNetwork","realProviders","taskEffectAuthority","walletUsed"):
 assert x[k] is False
print(json.dumps({"filesystem":a.filesystem,"aggregateReceiptMatchesExpected":True,"assertionGroups":x["assertionGroups"],"queryCalls":x["processCounts"]["query"],"batchNativeQueryCounts":x["batchNativeQueryCounts"]},sort_keys=True))
