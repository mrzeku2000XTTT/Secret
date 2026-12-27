#!/usr/bin/env python3
"""Stage exact bounded multi-slot inbox plus read-only metadata query root."""
import argparse,hashlib,json,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
PIN='fcb98fb0d249a67bfb14049398c32d6169f529d5fb7052df94ce029bc679447e'
STAGE='3a516c06e781cb233c7bbd0864a3fdb95ab2f725e7d5404acda909d5f9e1a183'
MULTI='a4529d5c69d2e6529e16d820cccc1528c4c834d99b04216d3c2e14ce37d0db58'
def H(b):return hashlib.sha256(b).hexdigest()
def ck(p,pin):
    if not p.is_file()or p.is_symlink():raise SystemExit('nonregular source')
    b=p.read_bytes()
    if H(b)!=pin:raise SystemExit('source pin mismatch: '+p.name)
    return b
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('gateway','gateway-manifest','relay-source','ack-source','prior-source','pipe-source','inbox-source','multi-source','dest'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();v=a.multi_source.resolve(strict=True);d=a.dest.resolve()
    assert __debug__ and not d.exists()and all(x!=d and x not in d.parents for x in(v,HERE))
    for l in ck(v/'SOURCE-SHA256.txt',PIN).decode().splitlines():
        pin,n=l.split('  ',1);assert '/'not in n and n not in ('.','..');ck(v/n,pin)
    ck(v/'stage.py',STAGE)
    local={}
    for l in (HERE/'SOURCE-SHA256.txt').read_text().splitlines():
        pin,n=l.split('  ',1);assert '/'not in n and n not in ('.','..');local[n]=pin
    source=ck(HERE/'query.blood',local['query.blood'])
    cmd=[sys.executable,'-I','-B',str(v/'stage.py')]
    for n in ('gateway','gateway_manifest','relay_source','ack_source','prior_source','pipe_source','inbox_source','dest'):cmd.extend(['--'+n.replace('_','-'),str(getattr(a,n).resolve())])
    subprocess.run(cmd,check=True)
    path=d/'receiver/receipt-pipe/multi.blood';b=ck(path,MULTI)
    entry=b'pub fn main()->u8{provide{std.sys.Host,secret.durable.Posix,secret.crypto.Sodium,secret.clock.ClockSource}{multi_entry()}}'
    if b.count(entry)!=1:raise SystemExit('unexpected prior root')
    path.write_bytes(b.replace(entry,b''))
    with (d/'receiver/receipt-pipe/query.blood').open('xb')as f:f.write(source)
    print(json.dumps({'priorMultiSourceManifestVerified':True,'newNativeSources':1,'networkAccessUsed':False},sort_keys=True))
if __name__=='__main__':main()
