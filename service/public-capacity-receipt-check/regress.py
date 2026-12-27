#!/usr/bin/env python3
"""Deterministic tests over only the public PR17 JSON and in-memory edits."""
import argparse
from copy import deepcopy
import json
import runpy
from pathlib import Path
from tempfile import TemporaryDirectory

mod = runpy.run_path(str(Path(__file__).with_name('check_public.py')))
aud, load, run = (mod[k] for k in ('audit', 'load', 'run'))


def rejects(fn):
    try:
        fn()
    except ValueError:
        return 1
    raise RuntimeError('test case unexpectedly accepted')


def leaves(value, path=()):
    if isinstance(value, dict):
        for key in sorted(value):
            yield from leaves(value[key], path + (key,))
    elif isinstance(value, list):
        for i, sub in enumerate(value):
            yield from leaves(sub, path + (i,))
    else:
        yield path


def regress(source):
    result = run(source)
    raw = (source / 'VERIFICATION.json').read_bytes()
    raw_plan = (source / 'EXPECTED-COUNTS.json').read_bytes()
    receipt, plan = load(raw), load(raw_plan)
    paths = [('aggregate_receipt',) + p for p in leaves(receipt['aggregate_receipt'])]
    paths += [('actualVerifiedSelectedWitnessSizes', i) for i in range(6)]
    paths += [(k,) for k in mod['TOP_FALSE'] + ['runtime_verified', 'new_native_binary_sha256']]
    for path in paths:
        edited = deepcopy(receipt)
        slot = edited
        for key in path[:-1]:
            slot = slot[key]
        k = path[-1]
        v = slot[k]
        slot[k] = not v if type(v) is bool else v + 1 if type(v) is int else 'edited'
        rejects(lambda: aud(edited, plan))

    def special(path, value):
        ed = deepcopy(receipt)
        obj = ed
        for k in path[:-1]:
            obj = obj[k]
        obj[path[-1]] = value
        return rejects(lambda: aud(ed, plan))

    shape_cases = sum([special(('aggregate_receipt','checks'), []),
                       special(('aggregate_receipt','capacityProbe','currentAuthority'), 0),
                       special(('aggregate_receipt','capacityProbe','selectedNativeQueryCounts','success'), True),
                       special(('aggregate_receipt','capacityProbe','committedReceiptCount'), 8.0),
                       special(('aggregate_receipt','capacityProbe','successfulBatchSelectionSizes'), [3,8,3,5,8,7,8]),
                       special(('actualVerifiedSelectedWitnessSizes',), [1,2,3,4,5,6,7,8])])
    bad_plan = deepcopy(plan)
    bad_plan['baselinePreviouslyVerified']['processCounts']['query'] += 1
    baseline = rejects(lambda: aud(receipt, bad_plan))
    parsing = rejects(lambda: load(b'{"a":0,"a":0}')) + rejects(lambda: load(b'{"n":NaN}'))
    with TemporaryDirectory() as tmp:
        p = Path(tmp)
        (p/'VERIFICATION.json').write_bytes(raw + b'\n')
        (p/'EXPECTED-COUNTS.json').write_bytes(raw_plan)
        pins = rejects(lambda: run(p))
        (p/'VERIFICATION.json').write_bytes(raw)
        (p/'EXPECTED-COUNTS.json').write_bytes(raw_plan + b'\n')
        pins += rejects(lambda: run(p))
    return dict(result, positivePinnedReceipts=1, editedPublicClaimCases=len(paths), shapeCases=shape_cases,
                baselineArithmeticCase=baseline, strictJSONCases=parsing, contentPinCases=pins,
                totalNegativeCases=len(paths)+shape_cases+baseline+parsing+pins)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pr17_directory', type=Path)
    print(json.dumps(regress(parser.parse_args().pr17_directory), indent=2, sort_keys=True))
