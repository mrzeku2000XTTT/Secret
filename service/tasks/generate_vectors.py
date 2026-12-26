"""Independent deterministic canonical payload/digest oracle; data only."""
import json,hashlib,pathlib,struct
H=lambda b:hashlib.sha256(b).digest()
text=lambda s:struct.pack("<H",len(s.encode()))+s.encode()
D=bytes([17])*32;R=bytes([34])*32;C=bytes([51])*32
rows=[
 (1,bytes([3])+text("Verify • node")+text("Kumusta, Ivy\nCheck the proof.")),
 (2,D),
 (3,D+text("Missing authority")),
 (4,D+bytes([48])+text("Working")),
 (5,D+R+text("Verified")),
 (6,R+C),
 (7,D+text("Owner cancelled"))
]
vectors=[]
out=['namespace secret.tasks','priv fn expected(tag:u8)->Vec<u8>{match tag{']
for tag,payload in rows:
 raw=b'STASKV01'+bytes([tag])+payload
 d=H(b'SECRET_TYPED_PAYLOAD_V1'+raw)
 vectors.append({'tag':tag,'bytes':raw.hex(),'digest':d.hex()})
 out.append(str(tag)+'=>['+','.join(map(str,raw))+'],')
out.append('_=>[]}}')
out.append('priv fn expected_digest(tag:u8)->[u8;32]{match tag{')
for x in vectors:out.append(str(x['tag'])+'=>['+','.join(map(str,bytes.fromhex(x['digest'])))+'],')
out.append('_=>[0u8;32]}}')
pathlib.Path('vectors.blood').write_text('\n'.join(out)+'\n')
pathlib.Path('VECTORS.json').write_text(json.dumps(vectors,indent=2)+'\n')
