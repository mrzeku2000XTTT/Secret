#!/usr/bin/env python3
"""Emit extended QA source only from exact verified PR15 harness; never run it."""
import argparse,ast,hashlib
from pathlib import Path
a=argparse.ArgumentParser();a.add_argument('--prior',type=Path,required=True);a.add_argument('--output',type=Path,required=True);z=a.parse_args()
assert __debug__
raw=z.prior.read_bytes();assert hashlib.sha256(raw).hexdigest()=='beba382128e75ed06c4ba8e1b7c9111f1061b50e6510602c3f2d26e750d38738'
s=raw.decode();marker="print(json.dumps({'filesystem':fs,'nativeQuerySha256':a.query_sha,"
assert s.count(marker)==1
extension=Path(__file__).with_name('capacity_extension.py.inc').read_text()
idx=s.index(marker)
# Original 118 groups source unchanged; only append distinct fixture and new
# aggregate fields to the final sanitized result.
s=s[:idx]+extension+'\n'+s[idx:]
assert s.count(marker)==1
s=s.replace(marker,"print(json.dumps({'filesystem':fs,'nativeQuerySha256':a.query_sha,'capacityProbe':capacity_stats,",1)
ast.parse(s)
with z.output.open('xb')as f:f.write(s.encode())
