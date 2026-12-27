#!/usr/bin/env python3
"""Independent *synthetic-only* canonical V4 API grant/request/freshness oracle.
No network/provider, key file or native implementation access. Caller/admin
Ed25519 synthetic key objects are supplied in memory only by the isolated
integration harness; never serialize private keys or sensitive commitments.
"""
import hashlib,struct,json,argparse
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
H=lambda b:hashlib.sha256(b).digest();le=lambda n:struct.pack('<Q',n);Z16=bytes(16);Z32=bytes(32)
HTTP,MCP=1,2
LIST_TASKS,READ_TASK,CREATE_TASK,TRANSITION,LIST_AGENTS,READ_RECEIPT=range(1,7)
READ,CREATE,EVENT,IDENTITY,RECEIPT=1,2,4,8,16
GRANT=b'SECRET-IVY004-CALLER-GRANT-V1';REQUEST=b'SECRET-IVY004-CALLER-REQUEST-V1';EFFECT=b'SECRET-IVY004-LOGICAL-EFFECT-V1';FRESH=b'SECRET-IVY003-REGISTRY-FRESHNESS-V1'

def commit(tag,body):return H(tag+le(len(body))+body)
def receipt_sig_input(pin):assert len(pin)==32;return b'SECRET-IVY-001-RECEIPT-V1'+le(len(pin))+pin

def public(k):return k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
def sign_body(key,tag,body):
 assert isinstance(key,Ed25519PrivateKey)
 pin=commit(tag,body);sig=key.sign(receipt_sig_input(pin));verify_body(public(key),tag,body,sig);return body+sig

def verify_body(pk,tag,body,sig):
 assert len(pk)==32 and len(sig)==64
 Ed25519PublicKey.from_public_bytes(pk).verify(sig,receipt_sig_input(commit(tag,body)))

def raw(x,n,nonzero=True):
 assert isinstance(x,bytes)and len(x)==n and (any(x)if nonzero else True);return x

def bounded(n,lo,hi):assert type(n)is int and lo<=n<=hi;return n

def grant_body(*,workspace,member,member_pk,generation,genesis,registry_pin,revision,caller_pk,grant_id,permissions,audiences,event_mask=0,offer_scope=0,wide=True,task=Z16,issued,expiry):
 for x,n in [(workspace,16),(member,16),(member_pk,32),(genesis,32),(registry_pin,32),(caller_pk,32),(grant_id,16)]:raw(x,n)
 bounded(generation,1,64);bounded(revision,1,64);bounded(permissions,1,31);bounded(audiences,1,3);bounded(offer_scope,0,7)
 assert caller_pk!=member_pk and event_mask&126==event_mask and 0<=event_mask<=126 and 0<issued<expiry and expiry-issued<=3600
 assert bool(permissions&CREATE)==bool(offer_scope) and bool(permissions&EVENT)==bool(event_mask)
 assert type(wide)is bool and (task==Z16 if wide else len(task)==16 and any(task) and not permissions&IDENTITY)
 b=(b'SECGRV04'+workspace+member+member_pk+le(generation)+genesis+registry_pin+le(revision)+caller_pk+grant_id+bytes([permissions,audiences,event_mask,offer_scope,int(wide),0,0,0])+task+le(issued)+le(expiry));assert len(b)==240;return b

def binding(*,audience,operation,task=Z16,peer=Z16,receipt=Z32,cursor=0,page=0,expected_version=0,kind=0,requested_scopes=0,payload_digest=Z32):
 assert audience in(HTTP,MCP);bounded(operation,1,6);bounded(requested_scopes,0,7)
 for x,n in [(task,16),(peer,16),(receipt,32),(payload_digest,32)]:raw(x,n,False)
 for v in (cursor,page,expected_version):bounded(v,0,2**64-1)
 if operation in(LIST_TASKS,LIST_AGENTS):assert task==peer==Z16 and receipt==payload_digest==Z32 and 1<=page<=64 and expected_version==kind==requested_scopes==0
 elif operation in(READ_TASK,READ_RECEIPT):assert any(task) and peer==Z16 and payload_digest==Z32 and cursor==page==expected_version==kind==requested_scopes==0 and (receipt==Z32 if operation==READ_TASK else any(receipt))
 else:
  assert any(task)and any(peer)and receipt==Z32 and page==cursor==0 and any(payload_digest)
  if operation==CREATE_TASK:assert kind==1 and 1<=requested_scopes<=7 and expected_version==0
  else:assert 2<=kind<=7 and requested_scopes==0 and expected_version>0
 b=bytes([audience,operation,kind,requested_scopes,0])+task+peer+receipt+le(cursor)+le(page)+le(expected_version)+payload_digest;assert len(b)==125;return b

def request_body(grant_wire,request_id,binding_bytes,challenge,issued,expiry):
 assert len(grant_wire) in (240,304);raw(request_id,16);raw(challenge,32);assert len(binding_bytes)==125 and 0<issued<expiry and expiry-issued<=60
 b=b'SECRQV04'+commit(GRANT,grant_wire[:240])+request_id+binding_bytes+challenge+le(issued)+le(expiry);assert len(b)==229;return b

def effect_digest(binding_bytes):assert len(binding_bytes)==125;return commit(EFFECT,binding_bytes[1:])

def typed_text(s,limit,required=False):
 assert isinstance(s,str);b=s.encode('utf-8',errors='strict');assert len(b)<=limit and (not required or b)
 assert all(x>=32 and x!=127 or x in(9,10)for x in b)
 return struct.pack('<H',len(b))+b

def payload(kind,**f):
 bounded(kind,1,7);b=b'STASKV01'+bytes([kind])
 if kind==1:b+=bytes([bounded(f['scopes'],1,7)])+typed_text(f['title'],96,True)+typed_text(f['brief'],4096,True)
 elif kind==2:b+=raw(f['offer'],32)
 elif kind==3:b+=raw(f['offer'],32)+typed_text(f['reason'],512,True)
 elif kind==4:b+=raw(f['offer'],32)+bytes([bounded(f['progress'],0,100)])+typed_text(f.get('note',''),1024)
 elif kind==5:b+=raw(f['offer'],32)+raw(f['result'],32)+typed_text(f.get('summary',''),1024)
 elif kind==6:b+=raw(f['result'],32)+raw(f['receipt'],32)
 else:b+=raw(f['offer'],32)+typed_text(f['reason'],512,True)
 assert len(b)<=4352;return b

def payload_digest(wire):assert wire[:8]==b'STASKV01';return H(b'SECRET_TYPED_PAYLOAD_V1'+wire)

def freshness_body(*,workspace,member,genesis,revision,pin,challenge,issued,expiry):
 for x,n in [(workspace,16),(member,16),(genesis,32),(pin,32),(challenge,32)]:raw(x,n)
 assert 1<=revision<=64 and 0<issued<expiry and expiry-issued<=60
 b=b'SECFRE03'+workspace+member+genesis+le(revision)+pin+challenge+le(issued)+le(expiry);assert len(b)==160;return b

def public_kat(kat):
 x=json.loads(kat.read_bytes());r=lambda n,k:bytes([n])*k
 g=grant_body(workspace=r(9,16),member=r(1,16),member_pk=r(2,32),generation=1,genesis=r(3,32),registry_pin=r(4,32),revision=2,caller_pk=r(5,32),grant_id=r(6,16),permissions=7,audiences=3,event_mask=126,offer_scope=3,wide=True,issued=100,expiry=200)
 p=payload(1,scopes=3,title='synthetic task',brief='local only');pd=payload_digest(p)
 b=binding(audience=HTTP,operation=CREATE_TASK,kind=1,requested_scopes=3,task=r(99,16),peer=r(2,16),payload_digest=pd)
 w=request_body(g,r(10,16),b,r(8,32),100,150)
 assert g.hex()==x['grant_body'] and w.hex()==x['request_body'] and pd.hex()==x['canonical_payload_sha256']
 assert commit(GRANT,g).hex()==x['grant_commitment'] and commit(REQUEST,w).hex()==x['request_commitment']
 assert H(g+r(7,64)).hex()==x['grant_wire_sha256'] and H(w+r(9,64)).hex()==x['request_wire_sha256']
 assert effect_digest(b)==effect_digest(bytes([MCP])+b[1:]) and commit(REQUEST,w)!=commit(REQUEST,request_body(g,r(10,16),bytes([MCP])+b[1:],r(8,32),100,150))
 # Random in-memory synthetic-only keys; independent Python crypto smoke for
 # future actual native verification, not a native authority pass itself.
 a=Ed25519PrivateKey.generate();c=Ed25519PrivateKey.generate();assert public(a)!=public(c)
 sw=sign_body(a,GRANT,g);rw=sign_body(c,REQUEST,w)
 assert len(sw)==304 and len(rw)==293
 rejected=0
 for pk,tag,bd,sig in [(public(c),GRANT,g,sw[-64:]),(public(a),REQUEST,w,rw[-64:]),(public(a),GRANT,g[:-1]+bytes([g[-1]^1]),sw[-64:]),(public(c),REQUEST,w[:-1]+bytes([w[-1]^1]),rw[-64:]),(public(c),GRANT,w,rw[-64:])]:
  try:verify_body(pk,tag,bd,sig)
  except Exception:rejected+=1
 assert rejected==5
 return dict(result='PASS',scope='Independent source canonical KAT and Python synthetic signature reference only; no actual combined native gateway tested',katSHA256=H(kat.read_bytes()).hex(),grantBytes=304,requestBytes=293,payloadDigest=pd.hex(),effectDigest=effect_digest(b).hex(),audienceExcludedFromLogicalEffect=True,audienceIncludedInSignedRequest=True,independentNegativeSignatures=rejected,fixtureKeysExported=False,productionAuthenticated=False)
if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('--kat',type=Path,default=Path(__file__).resolve().parent.parent/'authority-v4/CANONICAL-KAT.json');a.add_argument('--receipt',type=Path);o=a.parse_args();out=json.dumps(public_kat(o.kat),indent=2,sort_keys=True)+'\n'
 if o.receipt:o.receipt.write_text(out)
 print(out)
