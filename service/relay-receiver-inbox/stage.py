#!/usr/bin/env python3
"""Exact private receipt-pipe stage plus the bounded receiver inbox source."""
import argparse,hashlib,json,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
PREV_MANIFEST='0bac3c5d9013ddfde97cdb2bf077751c3f6ec887082d29b7ac920e7e9e097c17'
PREV_STAGE='da23f6b220ccf28ccf74f151f5ea4e5972da949620eb1062e7f15dde989115cc'
PREV_RECEIVER='e549470fc8ce758661cedb50afc49e1748593ada11e8d2ddcd2f9d96288bcec7'
def H(b):return hashlib.sha256(b).hexdigest()
def checked(p,sha):
    if not p.is_file() or p.is_symlink():raise SystemExit('nonregular input')
    b=p.read_bytes()
    if H(b)!=sha:raise SystemExit('source pin mismatch: '+p.name)
    return b
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('gateway','gateway-manifest','relay-source','ack-source','prior-source','pipe-source','dest'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();v=a.pipe_source.resolve(strict=True);d=a.dest.resolve()
    assert not d.exists() and all(x!=d and x not in d.parents for x in(v,HERE))
    manifest=checked(v/'SOURCE-SHA256.txt',PREV_MANIFEST)
    for line in manifest.decode().splitlines():
        sha,name=line.split('  ',1);assert '/'not in name and name not in ('.','..');checked(v/name,sha)
    checked(v/'stage.py',PREV_STAGE)
    own={}
    for l in (HERE/'SOURCE-SHA256.txt').read_text().splitlines():
        sha,n=l.split('  ',1);assert '/'not in n and n not in ('.','..');own[n]=sha
    new={n:checked(HERE/n,own[n]) for n in ('inbox.blood','view_at.blood')}
    cmd=[sys.executable,'-I','-B',str(v/'stage.py')]
    for n in ('gateway','gateway_manifest','relay_source','ack_source','prior_source','dest'):cmd.extend(['--'+n.replace('_','-'),str(getattr(a,n).resolve())])
    subprocess.run(cmd,check=True)
    r=d/'receiver/receipt-pipe/receiver.blood';b=checked(r,PREV_RECEIVER)
    entry=b'pub fn main()->u8{provide{std.sys.Host,secret.durable.Posix,secret.crypto.Sodium,secret.clock.ClockSource}{entry()}}'
    if b.count(entry)!=1:raise SystemExit('unexpected receiver entry')
    r.write_bytes(b.replace(entry,b''))
    for path,source in ((d/'receiver/receipt-pipe/inbox.blood','inbox.blood'),(d/'receiver/endpoint-v3/transport-view-at.blood','view_at.blood')):
        with path.open('xb')as f:f.write(new[source])
    print(json.dumps({'exactEarlierReceiptPipeManifest':True,'newNativeSources':2,'networkAccessUsed':False},sort_keys=True))
if __name__=='__main__':main()
