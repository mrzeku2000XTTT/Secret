#!/usr/bin/env python3
"""Exact source-only staging of the private synthetic receipt pipe."""
import argparse,hashlib,json
from pathlib import Path,PurePosixPath
HERE=Path(__file__).resolve().parent
MANIFEST='e317189d7ee0c072afed74d61144bb18bd56b690341f2b5ce0da7885a254826f'
QUEUE='368a0f648d3dd15008dc27dc46fe8fccb3d4e70db475e1fa7b0eea7ba0f76982'
BRIDGE='4b95f78cb7f6bc74665accf91cd7f9e4a1fd6f5c3b35717e00dd07ce1349c6ba'
ACK='c32f411c684db384e12de3e43d24c3fb327d5e90b56e350a72724db36eb890c4'
PRIOR={'public_anchor.blood':'90cd68ca0439c22a10a3915744e29264110f4b8efe8d077b4d764fe1d73de287',
       'state.blood':'1dd099efa9891af289350ba1e36be2f3afa8c7a7be8952000c117e8ed3722020',
       'cli.blood':'71cab75ce9bd899cb0eff1a7a1501880c70fb574ba49cd12fb61d02d8aed60bc',
       'package.blood':'bde61d50ea4d8d6d1b0e5b60cef78ffcb42bc519fd60ccdb0d4b9669abb81c68'}
BASE=('crypto','clock','wire','provision','identity','registry-v3')
RECIPIENT=BASE+('endpoint-v3','durable','state','receipts','tasks')
def H(b):return hashlib.sha256(b).hexdigest()
def require(ok,msg):
    if not ok:raise SystemExit(msg)
def safe(n):
    q=PurePosixPath(n);require(q.parts and not q.is_absolute() and '..'not in q.parts and str(q)==n,'unsafe source path');return q
def checked(p,sha):
    require(p.is_file() and not p.is_symlink(),'nonregular source');b=p.read_bytes();require(H(b)==sha,'source mismatch: '+p.name);return b
def put(root,name,raw):
    p=root/name;p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb')as f:f.write(raw)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('gateway','gateway-manifest','relay-source','ack-source','prior-source','dest'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();g=a.gateway.resolve(strict=True);r=a.relay_source.resolve(strict=True);v=a.ack_source.resolve(strict=True);t=a.prior_source.resolve(strict=True);d=a.dest.resolve()
    require(not d.exists() and all(x!=d and x not in d.parents for x in (g,r,v,t,HERE)),'new scratch required')
    chosen={}
    for l in checked(a.gateway_manifest,MANIFEST).decode().splitlines():
        sha,name=l.split('  ',1);q=safe(name)
        if len(q.parts)==3 and q.parts[0]=='aggregate-v4' and q.parts[1] in RECIPIENT:
            require(q.suffix in ('.blood','.c'),'unexpected dependency')
            dst='/'.join(q.parts[1:]);require(dst not in chosen,'duplicate source')
            chosen[dst]=checked(g/q,sha)
    require(len(chosen)==47 and sum(n.split('/')[0]in BASE for n in chosen)==18,'unexpected exact dependency roster')
    local={}
    for l in (HERE/'SOURCE-SHA256.txt').read_text().splitlines():
        sha,n=l.split('  ',1);require(len(safe(n).parts)==1,'bad local path');local[n]=sha
    own={n:checked(HERE/n,local[n]) for n in ('frame.blood','owner_pipe.blood','receiver.blood','receiver_local.blood','receiver-package.blood')}
    previous={n:checked(t/n,x)for n,x in PRIOR.items()}
    queue=checked(r/'queue.blood',QUEUE);bridge=checked(r/'posix_bridge.c',BRIDGE);ack=checked(v/'ack.blood',ACK)
    d.mkdir(mode=0o700)
    owner=d/'owner';receiver=d/'receiver'
    for name,b in chosen.items():
        put(receiver,name,b)
        if name.split('/')[0]in BASE:put(owner,name,b)
    for dst in (owner,receiver):put(dst,'provision/transport-public-anchor.blood',previous['public_anchor.blood'])
    put(owner,'auth-ack-lab/state.blood',previous['state.blood'])
    main=b'pub fn main()->u8{provide{std.sys.Host,Posix,secret.crypto.Sodium,secret.clock.ClockSource}{entry()}}'
    cli=previous['cli.blood'];require(cli.count(main)==1,'unexpected prior CLI entry')
    # Stage only: replace original root entry with the new pipe-only root.
    # All prior owner parsing/locking/storage/verification functions remain exact.
    put(owner,'auth-ack-lab/cli.blood',cli.replace(main,b''))
    put(owner,'auth-ack-lab/package.blood',previous['package.blood'])
    for n,b in [('queue.blood',queue),('posix_bridge.c',bridge),('ack.blood',ack),('frame.blood',own['frame.blood']),('owner_pipe.blood',own['owner_pipe.blood'])]:put(owner,'auth-ack-lab/'+n,b)
    put(receiver,'endpoint-v3/transport-receipt-view.blood',own['receiver_local.blood'])
    for n,b in [('queue.blood',queue),('ack.blood',ack),('frame.blood',own['frame.blood']),('receiver.blood',own['receiver.blood']),('package.blood',own['receiver-package.blood'])]:put(receiver,'receipt-pipe/'+n,b)
    for dst,mods in ((owner,BASE+('auth-ack-lab',)),(receiver,RECIPIENT+('receipt-pipe',))):
        put(dst,'workspace.blood',('Workspace{members:'+json.dumps(mods,separators=(',',':'))+',toolchain:"0.0.22"}\n').encode())
    print(json.dumps({'ownerV3DependencyFiles':18,'receiverV3V4DependencyFiles':47,'priorOwnerSourcePins':4,'priorQueueBridgeAndVerifierPins':3,'newNativeSources':5,'networkAccessUsed':False},sort_keys=True))
if __name__=='__main__':main()
