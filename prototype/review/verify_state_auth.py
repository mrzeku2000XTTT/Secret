#!/usr/bin/env python3
"""Independent actual cross-layer public auth/nonce state gate, using synthetic
packets built by reference provider+independent Ed25519 implementation."""
import json,hashlib,tempfile,subprocess,shutil
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from reference_kat import Reference,ED
from wire_oracle import frame_header,signature_input
H=Path(__file__).resolve().parent;ROOT=H.parent; S=lambda b:hashlib.sha256(b).hexdigest()
def lit(b):return 'shx(b"'+(b.hex()if isinstance(b,bytes)else b)+'")'
def main():
 v=json.loads((H/'WIRE-KAT.json').read_text());r=Reference();key=bytes.fromhex(v['key']);nonce=bytes.fromhex(v['nonce']);seed=bytes.fromhex(v['seed']);pk=bytes.fromhex(v['sender_public']);other=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(ED[1][0])).public_key().public_bytes(Encoding.Raw,PublicFormat.Raw);ids=[bytes([x])*16 for x in [1,7,6,4,5,0]]
 # Deliberately reused nonce in a PUBLIC test vector only; a distinct signed
 # synthetic offer must be refused even though it is cryptographically valid.
 ad=frame_header(*ids,2,2_000_000_000,nonce,1);cipher=r.encrypt(key,nonce,ad,b'Q');sig=Ed25519PrivateKey.from_private_bytes(seed).sign(signature_input(nonce,ad,cipher));raw=ad+cipher+sig
 # Valid distinct new nonce is accepted after the rejected reused one.
 good_nonce=bytearray(nonce);good_nonce[0]^=1;good_nonce=bytes(good_nonce);ad2=frame_header(*ids,2,2_000_000_000,good_nonce,1);c2=r.encrypt(key,good_nonce,ad2,b'Q');s2=Ed25519PrivateKey.from_private_bytes(seed).sign(signature_input(good_nonce,ad2,c2));raw2=ad2+c2+s2
 # Modify the existing associated-data workspace while keeping crypto token from original.
 bad=bytearray(bytes.fromhex(v['wire']));bad[12]=2;bad=bytes(bad)
 t='''namespace secret.state
priv fn shx(a:[u8])->Vec<u8>{let v:Vec<u8>=[];for i in 0..a.len()/2{let x=a[i*2];let y=a[i*2+1];v.push((if x>=97{x-87}else{x-48})*16+(if y>=97{y-87}else{y-48}))};move v}
test "independent native public state authenticates exact wire, rejects fresh message reused nonce before mutation" {
 provide {secret.crypto.Sodium}{
'''
 t+=f'''let key={lit(key)};let pk={lit(pk)};let other={lit(other)};let now:u64=1999999990;
let .Ok(st)=create(Vec.filled(16,1u8),Vec.filled(16,5u8))else{{assert false;return}};
let .Ok(p)=secret.wire.parse({lit(v['wire'])})else{{assert false;return}};
let .Ok(a)=secret.crypto.open(key,pk,secret.wire.nonce(p),secret.wire.aad(p),secret.wire.ciphertext(p),secret.wire.signature(p))else{{assert false;return}};
assert apply(mut st,p,a,now)is .Err(.Identity);assert report(st).messages==0&&report(st).tasks==0&&report(st).last_now==0;
assert register_identity(mut st,Vec.filled(16,4u8),pk,true,false).is_ok();assert register_identity(mut st,Vec.filled(16,5u8),other,false,true).is_ok();
assert apply(mut st,p,a,now)is .Err(.Permission);assert report(st).messages==0&&report(st).tasks==0;
let .Ok(kd)=secret.crypto.pair_key_digest_for(key)else{{assert false;return}};assert register_pair(mut st,Vec.filled(16,4u8),Vec.filled(16,5u8),kd).is_ok();
let .Ok(bad)=secret.wire.parse({lit(bad)})else{{assert false;return}};assert apply(mut st,bad,a,now)is .Err(.Workspace);assert report(st).messages==0&&report(st).last_now==0;
let .Ok(q)=secret.wire.parse({lit(raw)})else{{assert false;return}};let .Ok(qa)=secret.crypto.open(key,pk,secret.wire.nonce(q),secret.wire.aad(q),secret.wire.ciphertext(q),secret.wire.signature(q))else{{assert false;return}};
assert apply(mut st,q,a,now)is .Err(.Auth);assert report(st).messages==0&&report(st).tasks==0;
let .Ok(x)=apply(mut st,p,a,now)else{{assert false;return}};assert x.status==.Offered&&!x.duplicate&&report(st).messages==1&&report(st).tasks==1;
assert apply(mut st,q,qa,now)is .Err(.Nonce);assert report(st).messages==1&&report(st).tasks==1&&report(st).last_now==now;
let .Ok(g)=secret.wire.parse({lit(raw2)})else{{assert false;return}};let .Ok(ga)=secret.crypto.open(key,pk,secret.wire.nonce(g),secret.wire.aad(g),secret.wire.ciphertext(g),secret.wire.signature(g))else{{assert false;return}};
let .Ok(y)=apply(mut st,g,ga,now)else{{assert false;return}};assert y.status==.Offered&&!y.duplicate&&report(st).messages==2&&report(st).tasks==2;
assert apply(mut st,g,ga,2000000000)is .Err(.Expired);assert report(st).messages==2&&report(st).last_now==now;
'''
 t+='}\n}\n';(H/'state_auth_review_tests.blood.source').write_text(t)
 dirs={'wire':ROOT/'envelope/wire','crypto':ROOT/'crypto','state':ROOT/'envelope/state'}
 names={'wire':['wire.blood','package.blood'],'crypto':['crypto.blood','sodium_bridge.c','package.blood'],'state':['state.blood','auth.blood','package.blood']}
 pins={f'{d}/{n}':S((p/n).read_bytes())for d,p in dirs.items()for n in names[d]}; logs=[]
 with tempfile.TemporaryDirectory(prefix='secret-independent-state-')as tmp:
  w=Path(tmp)
  for d,p in dirs.items():
   z=w/d;z.mkdir()
   for n in names[d]:shutil.copy(p/n,z/n)
  (w/'state/review.blood').write_text(t);(w/'workspace.blood').write_text('Workspace{members:["wire","crypto","state"],toolchain:"0.0.22"}')
  for cmd in [['blood','check'],['blood','test','--engine','native','--timeout','120'],['blood','lint']]:
   q=subprocess.run(cmd,cwd=w,text=True,capture_output=True);logs.append({'command':cmd,'returncode':q.returncode,'stdout':q.stdout,'stderr':q.stderr});print(q.stdout,q.stderr,flush=True);assert q.returncode==0
 (H/'STATE-AUTH-ACTUAL.json').write_text(json.dumps({'source_pins':pins,'reference_wire_sha256':v['wire_sha256'],'deliberate_public_test_nonce_reuse_wire_sha256':S(raw),'next_fresh_nonce_wire_sha256':S(raw2),'test_sha256':S(t.encode()),'logs':logs,'public_state_authenticator_verified':True,'real_keys':False,'network':False},sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
