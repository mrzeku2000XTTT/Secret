#!/usr/bin/env python3
"""Independent public-synthetic registry canonical bytes + Ed25519 oracle."""
import hashlib,json,struct
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
sha=lambda x:hashlib.sha256(x).digest()
le=lambda x:struct.pack('<Q',x)
ws=bytes([81])*16
def id_(n):return bytes([n])*16
def pk(role,gen):return Ed25519PrivateKey.from_private_bytes(sha(b'SECRET-IVY002-PUBLIC-ED25519-FIXTURE'+bytes([role])+le(gen))).public_key().public_bytes_raw()
def pair(a,b,g1,g2):
 k=sha(b'SECRET-IVY002-PUBLIC-PAIR-FIXTURE'+bytes([a,b])+le(g1)+le(g2))
 return sha(b'SECRET-IVY-001-PAIR-BIND-V1'+k)
admin=Ed25519PrivateKey.from_private_bytes(sha(b'SECRET-IVY002-PUBLIC-ADMIN-FIXTURE'+ws))
admin_pk=admin.public_key().public_bytes_raw()
assert admin_pk.hex()=='7631c0d25e7873ad06c81bec03882231930e07dc6c0ee32e6e9f9d143aab0c79'
def draft(rev,prev,g,revoke):
 roles=[(1,1,1,False,pk(1,1)),(2,g,0 if revoke else 3,revoke,pk(2,g-1 if revoke else g)),(3,1,2,False,pk(3,1))]
 pairs=[] if revoke else [(1,2,1,g),(2,1,g,1),(2,3,g,1),(3,2,1,g)]
 raw=b'SECIDV02'+ws+le(rev)+prev+bytes([len(roles),len(pairs)])
 for role,v,sc,rv,pub in roles:raw+=id_(role)+pub+le(v)+bytes([sc,rv])
 for a,b,ga,gb in pairs:raw+=id_(a)+id_(b)+le(ga)+le(gb)+pair(a,b,ga,gb)
 assert len(raw)==66+len(roles)*58+len(pairs)*80
 pin=sha(b'SECRET-IVY002-ADMIN-REGISTRY-V1'+le(len(raw))+raw)
 transcript=b'SECRET-IVY-001-RECEIPT-V1'+le(32)+pin
 sig=admin.sign(transcript);admin.public_key().verify(sig,transcript)
 return pin,dict(revision=rev,canonical_sha256=sha(raw).hex(),canonical_bytes=len(raw),registry_commitment=pin.hex(),admin_signature=sig.hex())
prev=bytes(32);out=[]
for rev,g,rv in [(1,1,False),(2,2,False),(3,3,True)]:
 prev,v=draft(rev,prev,g,rv);out.append(v)
p=Path(__file__).with_name('ORACLE.json')
p.write_text(json.dumps(dict(scope='PUBLIC_SYNTHETIC_FIXTURE_ONLY',python_crypto='cryptography Ed25519, hashlib SHA256',workspace='81 repeated 16',admin_public_key=admin_pk.hex(),rows=out,production_keys=False),indent=2,sort_keys=True)+'\n')
print('Independent registry commitments:',*(x['registry_commitment']for x in out))
