#!/usr/bin/env python3
"""Stage exact public reviewed sources only into a fresh synthetic ACK-review workspace."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import shutil

HERE=Path(__file__).resolve().parent
MANIFEST_SHA='e317189d7ee0c072afed74d61144bb18bd56b690341f2b5ce0da7885a254826f'
QUEUE_SHA='368a0f648d3dd15008dc27dc46fe8fccb3d4e70db475e1fa7b0eea7ba0f76982'
MODULES=('crypto','clock','wire','provision','identity','registry-v3')
def sha(b):return hashlib.sha256(b).hexdigest()
def check(ok,label):
    if not ok:raise SystemExit(label)
def safe_path(s):
    p=PurePosixPath(s)
    check(p.parts and not p.is_absolute() and '..'not in p.parts and str(p)==s,'invalid manifest path')
    return p
def verified(p,expected):
    check(p.is_file() and not p.is_symlink(),'missing regular source')
    b=p.read_bytes();check(sha(b)==expected,'source hash mismatch');return b
def write(p,b):
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb')as f:f.write(b)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--gateway',required=True,type=Path,help='Fresh immutable PR6 assemble_gateway.py output')
    p.add_argument('--gateway-manifest',required=True,type=Path,help='Exact PR6 gateway-source.sha256')
    p.add_argument('--queue',required=True,type=Path,help='Pinned original service/durable-relay/queue.blood')
    p.add_argument('--dest',required=True,type=Path,help='A new private scratch workspace')
    a=p.parse_args();g=a.gateway.resolve(strict=True);d=a.dest.resolve()
    check(not d.exists() and HERE not in d.parents and d!=HERE and g not in d.parents and d!=g,'fresh scratch required')
    ledger=verified(a.gateway_manifest,MANIFEST_SHA).decode()
    chosen={}
    for row in ledger.splitlines():
        expected,name=row.split('  ',1);q=safe_path(name)
        if len(q.parts)==3 and q.parts[0]=='aggregate-v4' and q.parts[1] in MODULES:
            check(q.suffix in ('.blood','.c'),'unexpected reviewed dependency type')
            dst='/'.join(q.parts[1:])
            check(dst not in chosen,'duplicate dependency')
            chosen[dst]=verified(g/q,expected)
    check(len(chosen)==18,'unexpected exact dependency roster')
    for module in MODULES:check(module+'/package.blood' in chosen,'missing dependency package')
    original=verified(a.queue,QUEUE_SHA)
    candidate={}
    local={}
    for row in (HERE/'SOURCE-SHA256.txt').read_text().splitlines():
        expected,name=row.split('  ',1);check(len(safe_path(name).parts)==1,'bad local path')
        local[name]=expected
    for name in ('ack.blood','tests.blood','package.blood'):
        candidate[name]=verified(HERE/name,local[name])
    d.mkdir(mode=0o700)
    for name,b in chosen.items():write(d/name,b)
    for name,b in candidate.items():write(d/'ack-review'/name,b)
    write(d/'ack-review/queue.blood',original)
    write(d/'workspace.blood',('Workspace{members:'+json.dumps([*MODULES,'ack-review'],separators=(',',':'))+',toolchain:"0.0.22"}\n').encode())
    print(json.dumps({'upstreamPinnedSources':len(chosen),'originalQueueSha256':QUEUE_SHA,'gatewayManifestSha256':MANIFEST_SHA,'ownSources':len(candidate),'externalNetwork':False},sort_keys=True))
if __name__=='__main__':main()

