#!/usr/bin/env python3
"""Independent actual native integrated rotation/revocation and abuse tests."""
import ctypes,hashlib,json,os,struct,subprocess,tempfile,stat,sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
assert len(sys.argv)==2, 'usage: python review.py /path/to/exact-native-binary'
B=Path(sys.argv[1]).resolve();PIN="b593ed047dc2f5b757601b45ba80ab91bc642cafd5b481e121347a074e592c5d"
sha=lambda b:hashlib.sha256(b).digest()
assert sha(B.read_bytes()).hex()==PIN
H=Path(__file__).resolve().parent;time=10000;records=[];roots={}
ws=bytes([81])*16
roles={1:'sender',2:'recipient',3:'worker'}
le=lambda n:struct.pack('<Q',n)
u32=lambda n:struct.pack('<I',n)
def id_(r):return bytes([r])*16
def seed(r,g):return sha(b'SECRET-IVY002-PUBLIC-ED25519-FIXTURE'+bytes([r])+le(g))
def pk(r,g):return Ed25519PrivateKey.from_private_bytes(seed(r,g)).public_key().public_bytes_raw()
def pair(s,r,sg,rg):return sha(b'SECRET-IVY002-PUBLIC-PAIR-FIXTURE'+bytes([s,r])+le(sg)+le(rg))
def kd(s,r,sg,rg):return sha(b'SECRET-IVY-001-PAIR-BIND-V1'+pair(s,r,sg,rg))
admin=Ed25519PrivateKey.from_private_bytes(sha(b'SECRET-IVY002-PUBLIC-ADMIN-FIXTURE'+ws))
assert admin.public_key().public_bytes_raw().hex()=="7631c0d25e7873ad06c81bec03882231930e07dc6c0ee32e6e9f9d143aab0c79"
def commit(raw):return sha(b'SECRET-IVY002-ADMIN-REGISTRY-V1'+le(len(raw))+raw)
def signature(raw):return admin.sign(b'SECRET-IVY-001-RECEIPT-V1'+le(32)+commit(raw))
def snapshot(root):return {p.name:sha(p.read_bytes()).hex() for p in sorted(root.iterdir()) if p.is_file()}
def new(name):
 root=Path(tempfile.mkdtemp(prefix="secret-ivy002-identity-review-",dir="/tmp"));assert stat.S_IMODE(root.stat().st_mode)==0o700;roots[name]=root;return root
def call(root,role,action,arg='-',ok=True,why=None):
 global time
 time+=1
 old=snapshot(root)
 args=[str(B),'--synthetic-local-v2-lab',str(root),role,action,str(arg),str(time)]
 p=subprocess.run(args,text=True,capture_output=True,timeout=15)
 r=dict(case=next(k for k,v in roots.items()if v==root),role=role,action=action,slot=str(arg),exit=p.returncode,expected_ok=ok)
 if ok:
  assert p.returncode==0,(args,p.stdout,p.stderr)
  j=json.loads(p.stdout);assert j['ok'] and j['mode']=='synthetic-local-v2-lab' and not j['anchorConfirmed'] and not j['networkContacted'] and not j['walletUsed'] and not j['productionAuthenticated'] and not j['apiDeployed'] and not j['fullWorkspaceRollbackProtected']
  r['status']=j
 else:
  assert p.returncode==2 and 'refusal:' in p.stderr,(args,p.stdout,p.stderr)
  if why:assert why in p.stderr,(args,p.stderr)
  assert snapshot(root)==old,(args,'failure mutated root')
  r['refusal']=p.stderr.strip();r['all_root_files_unchanged']=True;j=None
 records.append(r);return j
def initialized(name):
 r=new(name);call(r,'admin','trust-init')
 for name in roles.values():call(r,name,'init')
 return r
steps=[(1,2),(2,1),(2,3),(3,2),(3,2),(2,3),(2,1),(1,2)]
def send(r,i):return call(r,roles[steps[i-1][0]],'send',i)
def recv(r,i):return call(r,roles[steps[i-1][1]],'receive',i)
def pair_event(r,i):send(r,i);return recv(r,i)
def trust_parse(root):
 data=(root/'trust.ledger').read_bytes();assert data[:8]==b'SECTRS02' and data[8]==1 and data[9:25]==ws and sha(data[:-32])==data[-32:]
 z,=struct.unpack_from('<I',data,25);pos=29+z+96;pending=data[pos];assert pending==0;pos+=1;offset=pos;count,=struct.unpack_from('<I',data,pos);pos+=4
 entries=[]
 for i in range(count):
  n,=struct.unpack_from('<I',data,pos);pos+=4;raw=data[pos:pos+n];pos+=n;sig=data[pos:pos+64];pos+=64
  assert raw[:8]==b'SECIDV02' and raw[8:24]==ws;assert struct.unpack_from('<Q',raw,24)[0]==i+1
  assert raw[32:64]==(commit(entries[-1][0]) if entries else bytes(32))
  admin.public_key().verify(sig,b'SECRET-IVY-001-RECEIPT-V1'+le(32)+commit(raw));entries.append((raw,sig))
 assert pos==len(data)-32
 return data,offset,entries
def replace(root,name,data):
 p=root/name;temp=root/'review-tamper.tmp';temp.write_bytes(data);os.chmod(temp,0o600);os.replace(temp,p)
# 1) Rotate recipient after both sides have Accepted; old packets must no
# longer authorize live duplicate, but sealed history must reopen and permit
# actual new participant generation to finish task.
r=initialized('rotate_after_accept')
pair_event(r,1);pair_event(r,2)
before=call(r,'recipient','status');assert before['parentStatus']=='Accepted'
rot=call(r,'admin','rotate','recipient')
assert rot['trustRevision']==2 and rot['trustPin']=="8e71d9c34ac914865b8fb5b11a06c1339ba3d042a490d921ae63726c772afbf7"
for role,action,slot in [('sender','send',1),('recipient','receive',1),('recipient','send',2),('sender','receive',2)]:call(r,role,action,slot,False,'Crypto')
re=call(r,'recipient','status');assert re['roleActive'] and re['roleGeneration']==2 and re['authenticatedMessages']==2 and re['parentStatus']=='Accepted'
for i in range(3,9):pair_event(r,i)
for role,want in [('sender',4),('recipient',8),('worker',4)]:
 st=call(r,role,'status');assert st['authenticatedMessages']==want
 if role!='worker':assert st['parentStatus']=='Receipted'
 if role!='sender':assert st['childStatus']=='Receipted'
rev=call(r,'admin','revoke','recipient')
assert rev['trustRevision']==3 and rev['trustPin']=="e766bc58b8519504a4384ed5940529c79f3ed8399e1eedc65af11e21cede68f1"
rr=call(r,'recipient','status');assert not rr['roleActive'] and rr['roleGeneration']==3 and rr['authenticatedMessages']==8 and rr['parentStatus']=='Receipted' and rr['childStatus']=='Receipted'
for role,action,slot in [('recipient','send',7),('sender','receive',7),('worker','send',5),('recipient','receive',5)]:call(r,role,action,slot,False,'Trust')
call(r,'admin','rotate','recipient',False,'Trust');call(r,'admin','revoke','recipient',False,'Trust')
_,_,entries=trust_parse(r);assert len(entries)==3
# 2) Outstanding old-key offer becomes unreceivable after recipient rotates.
rs=initialized('stale_outstanding')
send(rs,1);call(rs,'admin','rotate','recipient')
call(rs,'recipient','receive',1,False,'Crypto');call(rs,'sender','send',1,False,'Crypto')
assert call(rs,'recipient','status')['authenticatedMessages']==0
assert call(rs,'sender','status')['parentStatus']=='Offered'
# 3) Outstanding child offer becomes unreceivable after sender is revoked.
rv=initialized('revoked_outstanding')
pair_event(rv,1);pair_event(rv,2);send(rv,3);call(rv,'admin','revoke','recipient')
call(rv,'worker','receive',3,False,'Trust');call(rv,'recipient','send',3,False,'Trust')
st=call(rv,'recipient','status');assert not st['roleActive'] and st['authenticatedMessages']==3 and st['childStatus']=='Offered'
assert call(rv,'worker','status')['authenticatedMessages']==0
# 4) Correctly admin-signed malicious fixture scope escalation after prior
# immutable snapshot: valid synthetic Ed25519 but not an allowed exact
# scenario update. The CLI must not blindly accept arbitrary signed drafts.
rf=initialized('signed_fixture_grant')
data,off,entries=trust_parse(rf);assert len(entries)==1
old=entries[0][0];m=bytearray(old);m[24:32]=le(2);m[32:64]=commit(old)
# Legitimate-looking role3 signing and pair rotation, plus unauthorized
# change of worker scope from Work to Both (only runtime admin rotate/revoke
# commands are allowed in fixed synthetic scenario).
at=66+2*58;m[at+16:at+48]=pk(3,2);m[at+48:at+56]=le(2);m[at+56]=3
for i in range(m[65]):
 k=66+m[64]*58+i*80;s=m[k];r0=m[k+16]
 if s==3 or r0==3:
  sg=2 if s==3 else 1;rg=2 if r0==3 else 1
  m[k+32:k+40]=le(sg);m[k+40:k+48]=le(rg);m[k+48:k+80]=kd(s,r0,sg,rg)
new_raw=bytes(m);sig=signature(new_raw);admin.public_key().verify(sig,b'SECRET-IVY-001-RECEIPT-V1'+le(32)+commit(new_raw))
body=data[:off]+u32(2)+data[off+4:-32]+u32(len(new_raw))+new_raw+sig;replace(rf,'trust.ledger',body+sha(body))
_,_,x=trust_parse(rf);assert len(x)==2
call(rf,'admin','status',ok=False,why='Trust');call(rf,'recipient','status',ok=False,why='Trust')
# 5) Genuine signature and AEAD on a different workspace's canonical AAD.
# Test only with synthetic material, using separate random nonce.
rx=initialized('cross_workspace')
send(rx,1)
raw=(rx/'message-1.bin').read_bytes();assert raw[:8]==b'SECRETV1'
sodium=ctypes.CDLL('/lib/x86_64-linux-gnu/libsodium.so.23')
assert sodium.sodium_init()>=0
fn=sodium.crypto_aead_xchacha20poly1305_ietf_decrypt;fn.restype=ctypes.c_int
fn.argtypes=[ctypes.c_void_p,ctypes.POINTER(ctypes.c_ulonglong),ctypes.c_void_p,ctypes.c_void_p,ctypes.c_ulonglong,ctypes.c_void_p,ctypes.c_ulonglong,ctypes.c_void_p,ctypes.c_void_p]
enc=sodium.crypto_aead_xchacha20poly1305_ietf_encrypt;enc.restype=ctypes.c_int
enc.argtypes=[ctypes.c_void_p,ctypes.POINTER(ctypes.c_ulonglong),ctypes.c_void_p,ctypes.c_ulonglong,ctypes.c_void_p,ctypes.c_ulonglong,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p]
old_aad=raw[:152];old_c=raw[152:-64];key=pair(1,2,1,1)
def decrypt(aad,c):
 out=ctypes.create_string_buffer(len(c)-16);n=ctypes.c_ulonglong(0)
 assert fn(out,ctypes.byref(n),None,c,len(c),aad,len(aad),aad[124:148],key)==0
 return out.raw[:n.value]
plain=decrypt(old_aad,old_c);aad=bytearray(old_aad);aad[12:28]=bytes([82])*16
aad[124:148]=os.urandom(24);aad=bytes(aad)
out=ctypes.create_string_buffer(len(plain)+16);n=ctypes.c_ulonglong(0)
assert enc(out,ctypes.byref(n),plain,len(plain),aad,len(aad),None,aad[124:148],key)==0
cipher=out.raw[:n.value];assert decrypt(aad,cipher)==plain
msg=b'SECRET-IVY-001-AEAD-SIG-V1'+aad[124:148]+le(len(aad))+aad+le(len(cipher))+cipher
sender=Ed25519PrivateKey.from_private_bytes(seed(1,1));sig=sender.sign(msg);sender.public_key().verify(sig,msg)
replace(rx,'message-1.bin',aad+cipher+sig)
call(rx,'recipient','receive',1,False,'Trust')
assert call(rx,'recipient','status')['authenticatedMessages']==0
summary=dict(scope='ACTUAL_INTEGRATED_LOCAL_SYNTHETIC_IDENTITY_ROTATION_REVOCATION',binary_sha256=PIN,independent_roots=len(roots),calls=len(records),positive=sum(v['expected_ok']for v in records),refusals=sum(not v['expected_ok']for v in records),forbidden_effects=False,production_authenticated=False,hostile_rollback_protected=False,external_network=False,wallet=False,verified_signed_fixture_attack=True,verified_cross_workspace_signature_aead=True,records=records)
(H/'VERIFICATION.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
print('actual integrated cases',len(roots),'calls',len(records),'positive',summary['positive'],'refusal',summary['refusals'])
print('receipt',sha((H/'VERIFICATION.json').read_bytes()).hex())
# No private data: all roots are synthetic lab fixtures. Remove only roots
# created by this review, after recording the observed results.
import shutil
for p in roots.values():shutil.rmtree(p)
