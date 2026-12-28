#!/usr/bin/env python3
"""Independent actual Blood envelope parser differential against a reference
synthetic AEAD+signature packet. Wire parse itself is not authentication."""
import json,hashlib,shutil,tempfile,subprocess
from pathlib import Path
H=Path(__file__).resolve().parent;WIRE=H.parent/'envelope/wire'
S=lambda b:hashlib.sha256(b).hexdigest()
def main():
 v=json.loads((H/'WIRE-KAT.json').read_text()); raw=bytes.fromhex(v['wire']);assert S(raw)==v['wire_sha256'];assert len(raw)==232+len(bytes.fromhex(v['plaintext']))
 pins={n:S((WIRE/n).read_bytes())for n in ['wire.blood','package.blood','tests.blood']}
 t='''namespace secret.wire
priv fn refhex(a:[u8])->Vec<u8>{let v:Vec<u8>=[];for i in 0..a.len()/2{let x=a[i*2];let y=a[i*2+1];v.push((if x>=97{x-87}else{x-48})*16+(if y>=97{y-87}else{y-48}))};move v}
test "independent reference exact canonical signed ciphertext packet" {
 let want=refhex(b"'''+v['wire']+'''");let .Ok(p)=parse(want)else{assert false;return};
 assert aad(p)==refhex(b"'''+v['header']+'''");assert nonce(p)==refhex(b"'''+v['nonce']+'''");assert ciphertext(p)==refhex(b"'''+v['ciphertext']+'''");assert signature(p)==refhex(b"'''+v['signature']+'''");assert raw(p)==want
 let m=metadata(p);assert m.kind==OFFER&&m.sequence==1&&m.expiry==2000000000&&m.workspace==Vec.filled(16,1u8)&&m.task==Vec.filled(16,2u8)&&m.message==Vec.filled(16,3u8)&&m.sender==Vec.filled(16,4u8)&&m.recipient==Vec.filled(16,5u8)&&m.correlation==Vec.filled(16,0u8)
 let .Ok(r)=assemble(m,nonce(p),ciphertext(p),signature(p))else{assert false;return};assert r==want
}
test "independent reference wire malformed controls and parser auth boundary" {
 let want=refhex(b"'''+v['wire']+'''");
 for i in 0..want.len(){assert parse(want[0..i]).is_err()};let r=want.clone();r.push(0);assert parse(r).is_err()
 for byte in [0u64,1,2,255]{if byte!=1{let r=want.clone();r[8]=byte.to_u8();assert parse(r)is .Err(.Version);let r=want.clone();r[9]=byte.to_u8();assert parse(r)is .Err(.Suite)}}
 let r=want.clone();r[10]=8;assert parse(r)is .Err(.Kind);let r=want.clone();r[11]=1;assert parse(r)is .Err(.Malformed)
 let r=want.clone();for i in 124..148{r[i]=0};assert parse(r)is .Err(.Bounds)
 let r=want.clone();r[148]^=1;assert parse(r)is .Err(.Malformed)
 let r=want.clone();r[12]^=1;let .Ok(p)=parse(r)else{assert false;return};assert aad(p)!=want[0..152] // Structural parse must never imply signature or AEAD authentication.
 let r=want.clone();r[152]^=1;let .Ok(p)=parse(r)else{assert false;return};assert ciphertext(p)!=want[152..want.len()-64]
}
'''
 (H/'wire_review_tests.blood.source').write_text(t)
 logs=[]
 with tempfile.TemporaryDirectory(prefix='secret-independent-wire-')as tmp:
  w=Path(tmp);z=w/'wire';z.mkdir()
  for n in pins:shutil.copy(WIRE/n,z/n)
  (z/'review_tests.blood').write_text(t);(w/'workspace.blood').write_text('Workspace{members:["wire"],toolchain:"0.0.22"}')
  for cmd in [['blood','check'],['blood','test','--engine','vm','--timeout','120'],['blood','test','--engine','native','--timeout','120'],['blood','lint']]:
   q=subprocess.run(cmd,cwd=w,text=True,capture_output=True);logs.append({'command':cmd,'returncode':q.returncode,'stdout':q.stdout,'stderr':q.stderr});print(q.stdout,q.stderr,flush=True);assert q.returncode==0
 (H/'WIRE-ACTUAL.json').write_text(json.dumps({'source_pins':pins,'reference_wire_sha256':v['wire_sha256'],'review_test_sha256':S(t.encode()),'logs':logs,'actual_crypto_authenticated':False,'actual_parser_verified':True,'real_keys':False,'network':False},sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
