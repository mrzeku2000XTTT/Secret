#!/usr/bin/env python3
"""Check future aggregate counts and boundary flags only. No fixture execution."""
import argparse,json
from pathlib import Path
a=argparse.ArgumentParser();a.add_argument('--receipt',type=Path,required=True);a.add_argument('--filesystem',choices=('tmpfs','ext4'),default='tmpfs');a.add_argument('--query-sha',required=True);z=a.parse_args()
assert __debug__
w=json.loads(Path(__file__).with_name('EXPECTED-COUNTS.json').read_text())
x=json.loads(z.receipt.read_text());assert x['nativeQuerySha256']==z.query_sha and x['filesystem']==z.filesystem
assert len(set(x['checks']))==len(x['checks'])==x['assertionGroups']
for key,value in w['combinedExpected'].items():assert x[key]==value,key
assert x['batchSuccessfulQueries']==x['batchNativeQueryCounts']['success']
assert x['selectedSuccessfulQueries']==x['selectedNativeQueryCounts']['success']
c=x['capacityProbe'];e=w['additionalCapacityExpected']
for key,value in e.items():
 if key not in ('legacyQueryCalls','legacySuccessfulQueries'):assert c[key]==value,key
assert c['processCounts']['query']-sum(c['selectedNativeQueryCounts'].values())-sum(c['batchNativeQueryCounts'].values())==e['legacyQueryCalls']
assert c['successfulNativeQueries']-c['selectedNativeQueryCounts']['success']-c['batchNativeQueryCounts']['success']==e['legacySuccessfulQueries']
for key,value in w['baselinePreviouslyVerified'].items():
 if key in c:
  if isinstance(value,dict):assert {k:x[key][k]-c[key][k]for k in value}==value
  else:assert x[key]-c[key]==value
 elif key in ('legacyQueryCalls','legacySuccessfulQueries'):assert x[key]-e[key]==value
 else:raise AssertionError(key)
for k in ('historicalSignatureAndMembershipOracle','aggregateOnlyPrivateOutputVerified','newFixtureLocalSyntheticOnly'):assert c[k]is True
for k in ('currentAuthority','anchorConfirmed'):assert c[k]is False
for k in ('actualLocalRecipientRevocationRefused','exactIndependentHistoricalReceiptSignatureAndMembershipOracle','exactPublicMetadataHashOracle','selectedByteExactOracle','historicalCurrentDistinction','readOnlyNoMutation'):assert x[k]is True
for k in ('externalNetwork','realProviders','taskEffectAuthority','walletUsed'):assert x[k]is False
print(json.dumps({'aggregateReceiptMatchesExpected':True,'filesystem':z.filesystem,
 'assertionGroups':x['assertionGroups'],'nativeQueryCalls':x['processCounts']['query'],
 'capacityProbe':{k:c[k]for k in ('assertionGroups','committedReceiptCount','successfulBatchSelectionSizes','batchNativeQueryCounts','historicalSignatureAndMembershipOracle','aggregateOnlyPrivateOutputVerified','currentAuthority','anchorConfirmed')}},sort_keys=True))
