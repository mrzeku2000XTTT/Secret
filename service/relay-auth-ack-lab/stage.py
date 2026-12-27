#!/usr/bin/env python3
"""Reproduce bounded synthetic authenticated ACK transition with pinned upstream sources."""
import argparse,hashlib,json
from pathlib import Path,PurePosixPath
HERE=Path(__file__).resolve().parent
MANIFEST='e317189d7ee0c072afed74d61144bb18bd56b690341f2b5ce0da7885a254826f'
QUEUE='368a0f648d3dd15008dc27dc46fe8fccb3d4e70db475e1fa7b0eea7ba0f76982'
BRIDGE='4b95f78cb7f6bc74665accf91cd7f9e4a1fd6f5c3b35717e00dd07ce1349c6ba'
ACK='c32f411c684db384e12de3e43d24c3fb327d5e90b56e350a72724db36eb890c4'
MODULES=('crypto','clock','wire','provision','identity','registry-v3')
def H(b):return hashlib.sha256(b).hexdigest()
def require(ok,msg):
    if not ok:raise SystemExit(msg)
def safe(n):
    q=PurePosixPath(n);require(q.parts and not q.is_absolute() and '..'not in q.parts and str(q)==n,'unsafe source path');return q
def checked(p,sha):
    require(p.is_file() and not p.is_symlink(),'nonregular source');b=p.read_bytes();require(H(b)==sha,'source mismatch');return b
def put(root,name,raw):
    p=root/name;p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb')as f:f.write(raw)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('gateway','gateway-manifest','relay-source','ack-source','dest'):
        p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();g=a.gateway.resolve(strict=True);r=a.relay_source.resolve(strict=True);v=a.ack_source.resolve(strict=True);d=a.dest.resolve()
    require(not d.exists() and all(x!=d and x not in d.parents for x in (g,r,v,HERE)),'new scratch required')
    chosen={}
    for l in checked(a.gateway_manifest,MANIFEST).decode().splitlines():
        sha,name=l.split('  ',1);q=safe(name)
        if len(q.parts)==3 and q.parts[0]=='aggregate-v4' and q.parts[1] in MODULES:
            require(q.suffix in ('.blood','.c'),'unexpected dependency')
            dst='/'.join(q.parts[1:]);require(dst not in chosen,'duplicate source')
            chosen[dst]=checked(g/q,sha)
    require(len(chosen)==18,'unexpected V3 dependency roster')
    for n in MODULES:require(n+'/package.blood' in chosen,'missing package')
    local={}
    for l in (HERE/'SOURCE-SHA256.txt').read_text().splitlines():
        sha,n=l.split('  ',1);require(len(safe(n).parts)==1,'bad local path');local[n]=sha
    own={n:checked(HERE/n,local[n]) for n in ('state.blood','cli.blood','package.blood','public_anchor.blood')}
    queue=checked(r/'queue.blood',QUEUE);bridge=checked(r/'posix_bridge.c',BRIDGE);ack=checked(v/'ack.blood',ACK)
    d.mkdir(mode=0o700)
    for n,b in chosen.items():put(d,n,b)
    put(d,'provision/transport-public-anchor.blood',own['public_anchor.blood'])
    for n in ('state.blood','cli.blood','package.blood'):put(d,'auth-ack-lab/'+n,own[n])
    for n,b in [('queue.blood',queue),('posix_bridge.c',bridge),('ack.blood',ack)]:put(d,'auth-ack-lab/'+n,b)
    put(d,'workspace.blood',('Workspace{members:'+json.dumps([*MODULES,'auth-ack-lab'],separators=(',',':'))+',toolchain:"0.0.22"}\n').encode())
    print(json.dumps({'v3DependencyFiles':18,'priorQueueBridgeAndVerifierPins':3,'newNativeSources':4,'networkAccessUsed':False},sort_keys=True))
if __name__=='__main__':main()

