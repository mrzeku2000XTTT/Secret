#!/usr/bin/env python3
"""Read two public PR17 JSON artifacts. No Blood runtime or private witness."""
import argparse
import hashlib
import json
from pathlib import Path

EXPECTED_SHA = '691b6c1a2a544f92ac739dc7ccaeafc8a7a7919c976850b590631cb0d40ae291'
PUBLIC_SHA = '5443baa8d472ccc5f595a6958df970a91ce633bf932cd5833ef168ed4c8a8597'
QUERY_SHA = 'c189256bee43e33c1884a7b1421a3d2828c7dad23427720fd0cc47fe87851bc6'
TOP_FALSE = ('anchor_confirmed current_authority databasePublished nativeBinaryPublished '
             'privateFixturePublished privateProofPublished public_network real_credentials '
             'real_providers remote_service settlement_enabled task_authority wallet_used V5 '
             'actualNativeUnitRunnerExecuted freshExt4CapacityTestExecuted').split()
AGG_TRUE = ('actualLocalRecipientRevocationRefused exactIndependentHistoricalReceiptSignatureAndMembershipOracle '
            'exactPublicMetadataHashOracle selectedByteExactOracle historicalCurrentDistinction readOnlyNoMutation').split()
AGG_FALSE = 'externalNetwork realProviders taskEffectAuthority walletUsed'.split()
CAP_TRUE = 'historicalSignatureAndMembershipOracle aggregateOnlyPrivateOutputVerified newFixtureLocalSyntheticOnly'.split()
CAP_FALSE = 'currentAuthority anchorConfirmed'.split()


def need(condition, label):
    if not condition:
        raise ValueError(label)


def exact(a, b):
    # Unlike Python equality, JSON distinguishes 1, 1.0 and true.
    return json.dumps(a, sort_keys=True, allow_nan=False) == json.dumps(b, sort_keys=True, allow_nan=False)


def load(data):
    def unique(pairs):
        out = {}
        for k, v in pairs:
            need(k not in out, 'duplicate JSON key')
            out[k] = v
        return out
    def bad_constant(_):
        raise ValueError('non-finite JSON number')
    return json.loads(data.decode('utf-8'), object_pairs_hook=unique, parse_constant=bad_constant)


def audit(doc, plan):
    """Validate the retained public claims; no check-label or witness reconstruction."""
    agg = doc['aggregate_receipt']
    cap = agg['capacityProbe']
    baseline = plan['baselinePreviouslyVerified']
    extra = plan['additionalCapacityExpected']
    total = plan['combinedExpected']
    need(doc['runtime_verified'] is True, 'reported runtime status')
    for k in TOP_FALSE:
        need(doc[k] is False, 'envelope scope: ' + k)
    sizes = doc['actualVerifiedSelectedWitnessSizes']
    need(exact(sizes, [1, 2, 3, 5, 7, 8]), 'publicly claimed witness sizes')
    need(agg['nativeQuerySha256'] == doc['new_native_binary_sha256'] == QUERY_SHA, 'binary reference')
    need(agg['filesystem'] == 'tmpfs', 'filesystem scope')
    derived = {'legacyQueryCalls', 'legacySuccessfulQueries'}
    want_cap = {k: v for k, v in extra.items() if k not in derived}
    want_cap.update(dict.fromkeys(CAP_TRUE, True))
    want_cap.update(dict.fromkeys(CAP_FALSE, False))
    need(exact(cap, want_cap), 'capacity counts, selection order, flags or schema')
    want_agg = dict(total, capacityProbe=want_cap, filesystem='tmpfs', nativeQuerySha256=QUERY_SHA,
                    selectedSuccessfulQueries=total['selectedNativeQueryCounts']['success'],
                    batchSuccessfulQueries=total['batchNativeQueryCounts']['success'])
    want_agg.update(dict.fromkeys(AGG_TRUE, True))
    want_agg.update(dict.fromkeys(AGG_FALSE, False))
    need(exact(agg, want_agg), 'combined counts, flags or schema')
    # The sanitized extension makes these two legacy counters derivable, not observed.
    selected, batch = cap['selectedNativeQueryCounts'], cap['batchNativeQueryCounts']
    delta = dict(cap, legacyQueryCalls=cap['processCounts']['query']-sum(selected.values())-sum(batch.values()),
                 legacySuccessfulQueries=cap['successfulNativeQueries']-selected['success']-batch['success'])
    for k, before in baseline.items():
        v = ({sub: agg[k][sub] - delta[k][sub] for sub in before}
             if isinstance(before, dict) else agg[k] - delta[k])
        need(exact(v, before), 'baseline addition: ' + k)
    return dict(publicAggregateConsistent=True, assertionGroups=agg['assertionGroups'],
                queryCalls=agg['processCounts']['query'], additionalGroups=cap['assertionGroups'],
                additionalQueries=cap['processCounts']['query'], reportedSelectionSizes=sizes,
                independentNativeReplay=False, rawAssertionLabelsVerified=False, privateWitnessesVerified=False)


def read_public(path):
    with path.open('rb') as fp:
        data = fp.read(65537)
    need(len(data) <= 65536, 'public input exceeds 64 KiB')
    return data


def run(source):
    p = read_public(source / 'EXPECTED-COUNTS.json')
    need(hashlib.sha256(p).hexdigest() == EXPECTED_SHA, 'expected-count plan differs from PR17')
    raw = read_public(source / 'VERIFICATION.json')
    out = audit(load(raw), load(p))
    need(hashlib.sha256(raw).hexdigest() == PUBLIC_SHA, 'public file differs from PR17')
    return dict(out, publicVerificationSHA256=PUBLIC_SHA, expectedCountsSHA256=EXPECTED_SHA)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pr17_directory', type=Path)
    try:
        print(json.dumps(run(parser.parse_args().pr17_directory), sort_keys=True))
    except (OSError, UnicodeError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as err:
        parser.exit(1, 'Public PR17 aggregate refused: %s\n' % type(err).__name__)
