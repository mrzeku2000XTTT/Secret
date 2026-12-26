#!/usr/bin/env python3
"""Independent actual Blood/libsodium adapter differential. Uses exact public
vectors and independent expected wire. No operational secrets or external calls."""
import json,hashlib,shutil,tempfile,subprocess
from pathlib import Path
from reference_kat import AEAD,ED
H=Path(__file__).resolve().parent;CRYPTO=H.parent/'crypto';S=lambda b:hashlib.sha256(b).hexdigest()
def lit(b):return 'rvhex(b"'+(b.hex()if isinstance(b,bytes)else b)+'")'
def generate(v):
 t='''namespace secret.crypto
priv fn rvhex(a:[u8])->Vec<u8>{let v:Vec<u8>=[];for i in 0..a.len()/2{let x=a[i*2];let y=a[i*2+1];v.push((if x>=97{x-87}else{x-48})*16+(if y>=97{y-87}else{y-48}))};move v}
test "independent official XChaCha and three Ed25519 known answer vectors" {
 provide {Sodium}{
'''
 t+=f'''let k={lit(AEAD['key'])};let n={lit(AEAD['nonce'])};let a={lit(AEAD['aad'])};let m={lit(AEAD['message'])};let c={lit(AEAD['cipher'])};
let .Ok(ce)=raw_enc(k,n,a,m)else{{assert false;return}};assert ce==c;
let .Ok(md)=raw_dec(k,n,a,c)else{{assert false;return}};assert md==m;
let wrong=c.clone();wrong[wrong.len()-1]^=1;assert raw_dec(k,n,a,wrong)is .Err(.Authentication);
'''
 for j,(seed,pk,msg,sig)in enumerate(ED):
  t+=f'''let .Ok(id{j})=fixture_identity({lit(seed)})else{{assert false;return}};assert public_key(id{j})=={lit(pk)};
let .Ok(s{j})=raw_sign(synthetic_secret_key(id{j}),{lit(msg)})else{{assert false;return}};assert s{j}=={lit(sig)};assert raw_verify(public_key(id{j}),{lit(msg)},s{j});
let b{j}=s{j}.clone();b{j}[0]^=1;assert !raw_verify(public_key(id{j}),{lit(msg)},b{j});
'''
 t+='}\n}\n'
 t+='''test "independent canonical suite full seal open and receipt transcript" {
 provide {Sodium}{
'''
 t+=f'''let k={lit(v['key'])};let n={lit(v['nonce'])};let a={lit(v['header'])};let p={lit(v['plaintext'])};let c={lit(v['ciphertext'])};let sig={lit(v['signature'])};let pk={lit(v['sender_public'])};let commit={lit(v['receipt_commitment_for_signature_KAT_only'])};
let .Ok(id)=fixture_identity({lit(v['seed'])})else{{assert false;return}};let sk=synthetic_secret_key(id);assert public_key(id)==pk;
let .Ok(x)=seal(k,sk,n,a,p)else{{assert false;return}};assert x.ciphertext==c&&x.signature==sig;
let .Ok(y)=open(k,pk,n,a,c,sig)else{{assert false;return}};assert plaintext(y)==p&&sender_public_key(y)==pk&&nonce(y)==n&&associated_data(y)==a&&ciphertext(y)==c&&signature(y)==sig;
assert pair_key_digest(y)=={lit(S(b'SECRET-IVY-001-PAIR-BIND-V1'+bytes.fromhex(v['key'])))};
let .Ok(rs)=sign_receipt(sk,commit)else{{assert false;return}};assert rs=={lit(v['receipt_signature'])};assert verify_receipt(pk,commit,rs);assert !verify_receipt(pk,commit,sig);
let changed=commit.clone();changed[0]^=1;assert !verify_receipt(pk,changed,rs);assert !verify_receipt(pk,commit[0..31],rs);
let wk=k.clone();wk[0]^=1;assert open(wk,pk,n,a,c,sig)is .Err(.Authentication);
let wp=pk.clone();wp[0]^=1;assert open(k,wp,n,a,c,sig)is .Err(.Signature);
let wn=n.clone();wn[0]^=1;assert open(k,pk,wn,a,c,sig)is .Err(.Signature);
for i in [8u64,9,10,12,28,44,60,76,92,108,116,124,148]{{let wa=a.clone();wa[i]^=1;assert open(k,pk,n,wa,c,sig)is .Err(.Signature)}}
let wc=c.clone();wc[0]^=1;assert open(k,pk,n,a,wc,sig)is .Err(.Signature);
let ws=sig.clone();ws[0]^=1;assert open(k,pk,n,a,c,ws)is .Err(.Signature);
let .Ok(rsig)=raw_sign(sk,envelope_message(n,a,wc))else{{assert false;return}};assert open(k,pk,n,a,wc,rsig)is .Err(.Authentication);
assert open(k[0..31],pk,n,a,c,sig)is .Err(.Bounds);assert open(k,pk,n[0..23],a,c,sig)is .Err(.Bounds);assert open(k,pk,n,a,c[0..15],sig)is .Err(.Bounds);assert open(k,pk,n,a,c,sig[0..63])is .Err(.Bounds);
'''
 t+='''let n0=Vec.filled(24,11u8);let .Ok(empty)=seal(k,sk,n0,[],[])else{assert false;return};assert empty.ciphertext.len()==16;let .Ok(e)=open(k,pk,n0,[],empty.ciphertext,empty.signature)else{assert false;return};assert plaintext(e).len()==0;
let n1=Vec.filled(24,12u8);let long=Vec.filled(65536,19u8);let aa=Vec.filled(65536,20u8);let .Ok(big)=seal(k,sk,n1,aa,long)else{assert false;return};assert big.ciphertext.len()==65552;let .Ok(z)=open(k,pk,n1,aa,big.ciphertext,big.signature)else{assert false;return};assert plaintext(z)==long;
assert seal(k,sk,n1,aa,Vec.filled(65537,19u8))is .Err(.Bounds);assert seal(k,sk,n1,Vec.filled(65537,20u8),long)is .Err(.Bounds);
}
}
'''
 return t
def main():
 v=json.loads((H/'WIRE-KAT.json').read_text()); pins={n:S((CRYPTO/n).read_bytes())for n in ['crypto.blood','sodium_bridge.c','package.blood']};t=generate(v);(H/'crypto_review_tests.blood.source').write_text(t);logs=[]
 with tempfile.TemporaryDirectory(prefix='secret-independent-crypto-')as tmp:
  w=Path(tmp);z=w/'crypto';z.mkdir()
  for n in pins:shutil.copy(CRYPTO/n,z/n)
  (z/'review_tests.blood').write_text(t);(w/'workspace.blood').write_text('Workspace{members:["crypto"],toolchain:"0.0.22"}')
  for cmd in [['blood','check'],['blood','test','--engine','native','--timeout','120'],['blood','lint']]:
   q=subprocess.run(cmd,cwd=w,text=True,capture_output=True);logs.append({'command':cmd,'returncode':q.returncode,'stdout':q.stdout,'stderr':q.stderr});print(q.stdout,q.stderr,flush=True);assert q.returncode==0
  # This independent test package requires actual sodium; any VM pass is suspicious.
  cmd=['blood','test','--engine','vm','--timeout','120'];q=subprocess.run(cmd,cwd=w,text=True,capture_output=True);logs.append({'command':cmd,'returncode':q.returncode,'stdout':q.stdout,'stderr':q.stderr});print(q.stdout,q.stderr,flush=True);assert q.returncode!=0,'unsupported VM capability unexpectedly succeeded'
 (H/'CRYPTO-ACTUAL.json').write_text(json.dumps({'source_pins':pins,'reference_wire_sha256':v['wire_sha256'],'review_test_sha256':S(t.encode()),'logs':logs,'actual_crypto_authenticated':True,'real_keys':False,'network':False},sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
