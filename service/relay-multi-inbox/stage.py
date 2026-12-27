#!/usr/bin/env python3
"""Exact previous private inbox stage; add bounded multi-slot container."""
import argparse,hashlib,json,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
PIN='01e0c65d8d4a2264e3e2c9b1f73202946c57c49bda5d397b09050e482c3aab79'
STAGE='070fc9320e12e72ac71e0c9cf407bd54f47079b3d08979b56aee6b08c47d21b0'
INBOX='7b014fd0dcd061c0e588719d023137082f4f1154f2101a7dcd2b5bcf48e2f0f2'
def H(b):return hashlib.sha256(b).hexdigest()
def checked(p,expected):
    if not p.is_file()or p.is_symlink():raise SystemExit('nonregular input')
    b=p.read_bytes()
    if H(b)!=expected:raise SystemExit('pin mismatch: '+p.name)
    return b
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('gateway','gateway-manifest','relay-source','ack-source','prior-source','pipe-source','inbox-source','dest'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();v=a.inbox_source.resolve(strict=True);d=a.dest.resolve();assert __debug__ and not d.exists() and all(x!=d and x not in d.parents for x in(v,HERE))
    for line in checked(v/'SOURCE-SHA256.txt',PIN).decode().splitlines():
        sha,name=line.split('  ',1);assert '/'not in name and name not in ('.','..');checked(v/name,sha)
    checked(v/'stage.py',STAGE)
    own={}
    for line in (HERE/'SOURCE-SHA256.txt').read_text().splitlines():
        sha,n=line.split('  ',1);assert '/'not in n and n not in ('.','..');own[n]=sha
    new={n:checked(HERE/n,own[n]) for n in ('multi.blood','archive_receipt.blood')}
    cmd=[sys.executable,'-I','-B',str(v/'stage.py')]
    for n in ('gateway','gateway_manifest','relay_source','ack_source','prior_source','pipe_source','dest'):cmd.extend(['--'+n.replace('_','-'),str(getattr(a,n).resolve())])
    subprocess.run(cmd,check=True)
    path=d/'receiver/receipt-pipe/inbox.blood';b=checked(path,INBOX)
    entry=b'pub fn main()->u8{provide{std.sys.Host,secret.durable.Posix,secret.crypto.Sodium,secret.clock.ClockSource}{inbox_entry()}}'
    if b.count(entry)!=1:raise SystemExit('unexpected root entry')
    path.write_bytes(b.replace(entry,b''))
    for n,b in new.items():
        with (d/'receiver/receipt-pipe'/n).open('xb')as f:f.write(b)
    print(json.dumps({'exactSingleInboxManifest':True,'newNativeSources':2,'networkAccessUsed':False},sort_keys=True))
if __name__=='__main__':main()
