#!/usr/bin/env python3
"""Independent actual Secret M2 native relay capture validator. The only
accepted scenario is documented synthetic eight-step test. No external keys.
Does not execute task instructions, publish, or contact network. Never prints
plaintext or synthetic key material."""
import argparse,hashlib,json,struct
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from reference_kat import Reference
from wire_oracle import signature_input,receipt_input,decode_header
H=Path(__file__).resolve().parent;S=lambda b:hashlib.sha256(b).digest();MAX=65768
# slot, sender, recipient, task ordinal, directional seq, kind, correlation
SCENARIO=[(1,1,2,1,1,1,0),(2,2,1,1,1,2,1),(3,2,3,2,1,1,0),(4,3,2,2,1,2,3),(5,3,2,2,2,5,4),(6,2,3,2,2,6,5),(7,2,1,1,2,5,2),(8,1,2,1,2,6,7)]
TASK=b'SECRET-LAB-SYNTHETIC-HASH-INPUT-V1'
REP=lambda x,n:bytes([x])*n
def fixed_ids(step):
 slot,src,dst,task,seq,kind,corr=step
 return [REP(81,16),REP(96+task,16),REP(128+slot,16),REP(src,16),REP(dst,16),REP(128+corr if corr else 0,16)]
def parse(raw):
 assert 232<=len(raw)<=MAX and raw[:8]==b'SECRETV1';ad=raw[:152];m=decode_header(ad);assert len(raw)==232+m['length']
 return m,ad,raw[152:-64],raw[-64:]
def read_file(p,cap):
 assert p.is_file() and not p.is_symlink() and p.stat().st_size<=cap,f'bounded regular capture required: {p.name}';return p.read_bytes()
def verify(frames,scanroots):
 r=Reference();keys={i:Ed25519PrivateKey.from_private_bytes(REP(32+i,32))for i in (1,2,3)};pub={i:k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)for i,k in keys.items()}
 raws={};plains={};report=[];nonces=set();salts=set();sensitive=[]
 for p in frames:
  b=read_file(p,MAX);m,*_=parse(b);mid=bytes.fromhex(m['ids'][2]);slot=mid[0]-128;assert 1<=slot<=8 and mid==REP(128+slot,16) and slot not in raws;raws[slot]=b
 assert set(raws)==set(range(1,9))
 for step in SCENARIO:
  slot,src,dst,task,seq,kind,corr=step;raw=raws[slot];m,ad,ct,sig=parse(raw);ids=fixed_ids(step);assert m['ids']==[x.hex()for x in ids]and m['seq']==seq and m['kind']==kind and m['expiry']>0
  n=bytes.fromhex(m['nonce']);assert len(n)==24 and any(n) and (src,dst,n)not in nonces;nonces.add((src,dst,n));key=REP(192+8*src+dst,32);Ed25519PublicKey.from_public_bytes(pub[src]).verify(sig,signature_input(n,ad,ct));plain=r.decrypt(key,n,ad,ct);assert plain is not None and len(plain)==m['length'];plains[slot]=plain
  sensitive.extend([key,REP(32+src,32),REP(32+src,32)+pub[src],plain]);record={'slot':slot,'kind':kind,'sender':src,'recipient':dst,'task':task,'seq':seq,'correlation_slot':corr,'wire_sha256':S(raw).hex(),'wire_bytes':len(raw),'signature_verified':True,'aead_verified':True,'expected_plaintext_verified':False}
  if kind==1:assert plain==TASK
  elif kind==2:assert plain==b'SECAK001'+S(plains[corr])
  elif kind==5:assert plain==b'SECRS001'+S(TASK)
  elif kind==6:
   assert len(plain)==168 and plain[:8]==b'SECRCP01';salt=plain[8:40];assert any(salt)and salt not in salts;salts.add(salt);expected_result=S(raws[corr]);assert plain[40:72]==expected_result
   commitment=S(b'SECRET_RECEIPT_CANONICAL_V1'+b''.join(ids[:3])+ids[5]+expected_result+salt+ids[3]+ids[4])
   assert plain[72:104]==commitment;receipt_sig=plain[104:];Ed25519PublicKey.from_public_bytes(pub[src]).verify(receipt_sig,receipt_input(commitment));root=S(b'SECRET_MOCK_LEAF_V1'+commitment+receipt_sig);record['receipt_commitment']=commitment.hex();record['mock_leaf_root']=root.hex();record['receipt_signature_verified']=True;record['confirmed']=False;sensitive.append(salt)
  else:raise AssertionError('unexpected synthetic case')
  record['expected_plaintext_verified']=True;report.append(record)
 # Strict scan scope: only explicit native-run relay/ledger/log roots, not sources/binaries.
 candidates=set(Path(p).resolve()for p in frames)
 for p in scanroots:
  if p.is_dir():
   for f in p.rglob('*'):
    if f.is_file()and not f.is_symlink():candidates.add(f.resolve())
  elif p.is_file()and not p.is_symlink():candidates.add(p.resolve())
  else:raise AssertionError(f'unsupported scan input {p.name}')
 assert len(candidates)<=128;leaks=[];files=[]
 for p in sorted(candidates):
  data=read_file(p,4*1024*1024);hits=sum(1 for token in set(sensitive)if token and token in data);files.append({'name':p.name,'size':len(data),'sha256':S(data).hex(),'synthetic_sensitive_token_hits':hits});
  if hits:leaks.append({'name':p.name,'hits':hits})
 assert not leaks,leaks
 return {'scope':'actual independently checked local synthetic relay packet capture only','frames':report,'all_eight_auth_and_contents_verified':True,'mock_receipts_verified':len(salts),'anchor_confirmed':False,'nonce_uniqueness_within_capture':len(nonces)==8,'relay_ledger_log_scan':files,'secret_leaks':leaks,'provider':r.version,'real_keys':False,'live_network':False,'durable_rollback_security_verified':False}
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--frames',nargs=8,type=Path,required=True);ap.add_argument('--scan',nargs='*',type=Path,default=[]);ap.add_argument('--out',type=Path,default=H/'CAPTURE-ACTUAL.json');a=ap.parse_args();result=verify(a.frames,a.scan);a.out.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(f"Independently verified {len(result['frames'])} actual frames, {result['mock_receipts_verified']} receipts; scanned {len(result['relay_ledger_log_scan'])} files, zero synthetic sensitive-token leaks; anchor unconfirmed")
if __name__=='__main__':main()
