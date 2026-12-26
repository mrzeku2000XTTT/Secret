#!/usr/bin/env python3
import sys, struct, hashlib, json, stat
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'review'))
from reference_kat import Reference
from wire_oracle import decode_header,signature_input,receipt_input
S=lambda b:hashlib.sha256(b).digest(); U=lambda x,n=8:int(x).to_bytes(n,'little'); D=lambda b,o,n:int.from_bytes(b[o:o+n],'little'); REP=lambda x,n:bytes([x])*n
PIN='b593ed047dc2f5b757601b45ba80ab91bc642cafd5b481e121347a074e592c5d'
steps=[(1,1,2,1,1,1,0),(2,2,1,1,1,2,1),(3,2,3,2,1,1,0),(4,3,2,2,1,2,3),(5,3,2,2,2,5,4),(6,2,3,2,2,6,5),(7,2,1,1,2,5,2),(8,1,2,1,2,6,7)]
W=REP(81,16); TASK=b'SECRET-LAB-SYNTHETIC-HASH-INPUT-V1'; seeds={r:S(b'SECRET-IVY002-PUBLIC-ED25519-FIXTURE'+bytes([r])+U(1)) for r in (1,2,3)}
ids={r:Ed25519PrivateKey.from_private_bytes(v) for r,v in seeds.items()}; pk={r:v.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw) for r,v in ids.items()}
key=lambda s,r:S(b'SECRET-IVY002-PUBLIC-PAIR-FIXTURE'+bytes([s,r])+U(1)+U(1)); admin_seed=S(b'SECRET-IVY002-PUBLIC-ADMIN-FIXTURE'+W); admin=Ed25519PrivateKey.from_private_bytes(admin_seed); admin_pk=admin.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
assert admin_pk.hex()=='7631c0d25e7873ad06c81bec03882231930e07dc6c0ee32e6e9f9d143aab0c79'
base_sensitive=list(seeds.values())+[seeds[r]+pk[r] for r in seeds]+[admin_seed,admin_seed+admin_pk]+[key(s,r) for s,r in ((1,2),(2,1),(2,3),(3,2))]
draft=b'SECIDV02'+W+U(1)+b'\0'*32+bytes([3,4]);
for r,sc in [(1,1),(2,3),(3,2)]: draft+=REP(r,16)+pk[r]+U(1)+bytes([sc,0])
for s,r in ((1,2),(2,1),(2,3),(3,2)):draft+=REP(s,16)+REP(r,16)+U(1)+U(1)+S(b'SECRET-IVY-001-PAIR-BIND-V1'+key(s,r))
pin=S(b'SECRET-IVY002-ADMIN-REGISTRY-V1'+U(len(draft))+draft);assert pin.hex()=='d9d6f23bb0e0c79cef8885c0f7a9c1ca09b9bd6c905be80f389522904193016a'
ref=Reference();role_names={1:'sender',2:'recipient',3:'worker'}; revroles={v:k for k,v in role_names.items()}; step={st[0]:st for st in steps}
def anchor_check(a,mode):
 if mode==1:assert len(a)==16 and a[:8]==b'SECLAB02';v=D(a,8,8);assert 0<v<4102444800;return v
 assert len(a)==88 and a[:8]==b'SECRTM02' and any(a[8:40]);o=struct.unpack('<QQQ',a[40:64]);l=struct.unpack('<QQQ',a[64:88])
 for w,b,e in (o,l):assert 1577836800*10**9<=w<4102444800*10**9 and 0<b<=e<=9*10**18 and e-b<=10**8
 if l!=o:
  w,b,e=l;ow,ob,oe=o;assert w>=ow and b>=oe and e>oe;delta=w-ow;assert delta>=b-oe-2*10**9 and delta<=e-ob+2*10**9
 return l[0]//10**9

def inspect(root,mode):
 assert root.is_dir() and not root.is_symlink() and root.name.startswith('secret-ivy002-') and stat.S_IMODE(root.stat().st_mode)==0o700
 files=sorted(root.iterdir());assert len(files)<=32
 for f in files:assert f.is_file() and not f.is_symlink() and f.stat().st_size<262144
 sensitive=base_sensitive[:]; raw={i:(root/f'message-{i}.bin').read_bytes() for i in range(1,9)}; plaintext={}; receipt={}; nonces=set(); salts=set(); expiries={}
 for i,s,r,t,seq,kind,corr in steps:
  b=raw[i];m=decode_header(b[:152]);n=bytes.fromhex(m['nonce']);c=b[152:-64];sig=b[-64:];assert len(b)==232+m['length'];expected=[W,REP(96+t,16),REP(128+i,16),REP(s,16),REP(r,16),REP(128+corr if corr else 0,16)]
  assert m['ids']==[x.hex() for x in expected] and (m['seq'],m['kind'])==(seq,kind) and n not in nonces and any(n);nonces.add(n);expiries[i]=m['expiry'];ids[s].public_key().verify(sig,signature_input(n,b[:152],c));p=ref.decrypt(key(s,r),n,b[:152],c);assert p is not None and len(p)==m['length'];plaintext[i]=p;sensitive.append(p)
  if kind==1:assert p==TASK
  elif kind==2:assert p==b'SECAK001'+S(plaintext[corr])
  elif kind==5:assert p==b'SECRS001'+S(TASK)
  elif kind==6:
   assert len(p)==168 and p[:8]==b'SECRCP01';salt=p[8:40];assert any(salt) and salt not in salts;salts.add(salt);sensitive.append(salt);d=S(raw[corr]);assert p[40:72]==d;commit=S(b'SECRET_RECEIPT_CANONICAL_V1'+b''.join(expected[:3])+expected[5]+d+salt+expected[3]+expected[4]);assert p[72:104]==commit;ids[s].public_key().verify(p[104:],receipt_input(commit));receipt[i]=(commit.hex(),S(b'SECRET_MOCK_LEAF_V1'+commit+p[104:]).hex())
  else:raise AssertionError('kind')
 assert set(receipt)=={6,8}
 trust=(root/'trust.ledger').read_bytes();assert trust[:8]==b'SECTRS02' and trust[8]==mode and trust[9:25]==W and S(trust[:-32])==trust[-32:];z=D(trust,25,4);assert z==(16 if mode==1 else 88);ga=trust[29:29+z];global_time=anchor_check(ga,mode);p=29+z;pins=[trust[p+i*32:p+(i+1)*32] for i in range(3)];pos=p+96;assert trust[pos]==0;pos+=1;assert D(trust,pos,4)==1;pos+=4;z=D(trust,pos,4);pos+=4;assert trust[pos:pos+z]==draft;pos+=z;admin.public_key().verify(trust[pos:pos+64],receipt_input(pin));pos+=64;assert pos==len(trust)-32 and (root/'mode.bin').read_bytes()==b'SECMOD02'+bytes([mode])+W
 rows={};final_hash={};role_anchor={}
 for r,name in role_names.items():
  b=(root/f'{name}.ledger').read_bytes();assert b[:8]==b'SECDUR02' and b[8:12]==bytes([mode,0,0,0]) and b[12:28]==W and b[28:44]==REP(r,16) and S(b[:-32])==b[-32:] and S(b)==pins[r-1];z=D(b,44,2);assert z==len(ga);a=b[48:48+z];anchor=anchor_check(a,mode);assert 0<anchor<=global_time
  if mode==2:assert a[:64]==ga[:64] and (a==ga or (D(a,64,8)<=D(ga,64,8) and D(a,80,8)<=D(ga,72,8)))
  role_anchor[r]=a;cnt=D(b,46,2);expected=[st for st in steps if r in st[1:3]];assert cnt==len(expected);pos=48+z;es=[];prev=0
  for st in expected:
   i,s,dst,*_=st;direction=b[pos];at=D(b,pos+1,8);assert direction==(1 if r==s else 2) and b[pos+9:pos+41]==pin and prev<=at<=anchor and 0<expiries[i]-at<=3600
   if direction==1:assert expiries[i]-at==300
   n=D(b,pos+41,4);assert b[pos+45:pos+45+n]==raw[i] and n==len(raw[i]);pos+=45+n;prev=at;es.append((i,direction,at))
  assert pos==len(b)-32 and anchor==prev;rows[r]=es;final_hash[r]=S(b).hex()
 assert ga in role_anchor.values() and sum(map(len,rows.values()))==16
 def lj(r,es,anchor):
  b=b'SECDUR02\1\0\0\0'+W+REP(r,16)+U(16,2)+U(len(es),2)+b'SECLAB02'+U(anchor)
  for i,d,t in es:b+=bytes([d])+U(t)+pin+U(len(raw[i]),4)+raw[i]
  return S(b+S(b)).hex()
 log=(root/'process.log').read_bytes();reports=[json.loads(x) for x in log.splitlines()];expected=[('admin','trust-init',0)]+[(n,'init',0) for n in role_names.values()]+[(role_names[st[idx]],action,st[0]) for st in steps for action,idx in [('send',1),('receive',2)]]+[(n,'status',0) for n in role_names.values()];assert len(reports)==len(expected)==23
 count={r:0 for r in role_names};statuses={r:{} for r in role_names};latest={r:None for r in role_names};anchors={};last_hash={};prefix_verified=0;final_verified=0
 for x,(name,action,slot) in zip(reports,expected):
  assert (x['role'],x['action'],x['slot'])==(name,action,slot) and x['ok'] and not x['duplicate'] and x['schema']=='secret-local-status-v2' and x['mode']==('synthetic-local-v2-lab' if mode==1 else 'synthetic-local-v2-runtime') and x['clock']==('deterministic-lab' if mode==1 else 'same-boot-host-wall-monotonic-checked') and x['trustPin']==pin.hex() and x['trustRevision']==1 and x['recovery']=='none' and x['anchorAdapter']=='mock' and x['anchorStatus']=='unconfirmed'
  for k in ['anchorConfirmed','networkContacted','walletUsed','productionAuthenticated','apiDeployed','fullWorkspaceRollbackProtected']:assert x[k] is False
  assert x['wireSha256']==(S(raw[slot]).hex() if slot else None)
  if name=='admin':assert x['authenticatedMessages']==x['taskCount']==0 and x['roleGeneration']==0 and not x['roleActive'] and not x['roleInitialized'] and x['ledgerSha256'] is None;continue
  r=revroles[name];assert x['roleGeneration']==1 and x['roleActive'] and x['roleInitialized']
  if action=='init' and mode==1:
   hits=[t for t in range(max(1,rows[r][0][2]-4096),rows[r][0][2]+1) if lj(r,[],t)==x['ledgerSha256']];assert len(hits)==1;anchors[r]=hits[0]
  if slot:
   i,s,d,t,seq,k,c=step[slot];assert rows[r][count[r]][0]==i;anchors[r]=rows[r][count[r]][2];count[r]+=1;statuses[r][t]={1:'Offered',2:'Accepted',5:'Completed',6:'Receipted'}[k]
   if k==6:latest[r]=receipt[i]
  assert x['authenticatedMessages']==count[r] and x['taskCount']==len(statuses[r]) and x['parentStatus']==statuses[r].get(1) and x['childStatus']==statuses[r].get(2) and (x['receiptCommitment'],x['mockAnchorRoot'])==(latest[r] or (None,None))
  h=x['ledgerSha256'];assert isinstance(h,str) and len(bytes.fromhex(h))==32
  if mode==1:assert h==lj(r,rows[r][:count[r]],anchors[r]);prefix_verified+=1
  if action=='status':assert h==final_hash[r] and h==last_hash[r];final_verified+=1
  elif r in last_hash:assert h!=last_hash[r]
  last_hash[r]=h
 assert list(count.values())==[4,8,4] and final_verified==3
 tokens=set(sensitive);tokens|={k.hex().encode() for k in tokens}
 for f in files:assert not any(k and k in f.read_bytes() for k in tokens),f.name
 return {'mode':'lab' if mode==1 else 'runtime','actual_frames':8,'actual_ledger_entries':16,'actual_receipts':2,'verified_registry_signatures':1,'registry_pin':pin.hex(),'mode_bound':True,'role_pin_checks':3,'anchor_checks':4,'pending_absent':True,'verified_native_log_rows':23,'role_prefix_ledger_hashes':prefix_verified,'final_role_status_hashes':final_verified,'role_counts':list(count.values()),'unique_nonces':len(nonces),'unique_salts':len(salts),'scanned_files':len(files),'sensitive_tokens_found':0,'receipt_roots':{str(k):v[1] for k,v in receipt.items()},'trust_file_sha256':S(trust).hex(),'process_log_sha256':S(log).hex(),'role_ledger_sha256':final_hash,'anchor_confirmed':False,'network':False,'production_authentication':False}
if __name__=='__main__':
 assert len(sys.argv)==4;binary=Path(sys.argv[1]);assert S(binary.read_bytes()).hex()==PIN
 a=inspect(Path(sys.argv[2]),1);b=inspect(Path(sys.argv[3]),2);assert S(binary.read_bytes()).hex()==PIN
 print(json.dumps({'binary_sha256':PIN,'provider':ref.version,'captures':[a,b]},sort_keys=True))
