#!/usr/bin/env python3
"""Independent local crypto provider known-answer controls. Synthetic/public
vectors only. NOT a Secret protocol implementation, no network or real keys."""
import ctypes as C, hashlib, json, subprocess, sys, math
from pathlib import Path
H=Path(__file__).resolve().parent
LIB=Path('/lib/x86_64-linux-gnu/libsodium.so.23').resolve()
def digest(v): return hashlib.sha256(v).hexdigest()
X=lambda s:bytes.fromhex(s)
A=lambda n:(C.c_ubyte*n)()
I=lambda b:(C.c_ubyte*len(b)).from_buffer_copy(b) if b else A(1)
P=C.POINTER(C.c_ubyte); L=C.c_ulonglong; LP=C.POINTER(L)
class Reference:
 def __init__(self,lib=LIB):
  self.lib=Path(lib).resolve(); self.s=C.CDLL(str(self.lib));self.s.sodium_init.argtypes=[];self.s.sodium_init.restype=C.c_int
  if self.s.sodium_init()<0: raise RuntimeError('provider init failed')
  self.s.sodium_version_string.argtypes=[];self.s.sodium_version_string.restype=C.c_char_p
  self.version=self.s.sodium_version_string().decode()
  for n,sz in [('crypto_aead_xchacha20poly1305_ietf_keybytes',32),('crypto_aead_xchacha20poly1305_ietf_npubbytes',24),('crypto_aead_xchacha20poly1305_ietf_abytes',16),('crypto_sign_seedbytes',32),('crypto_sign_publickeybytes',32),('crypto_sign_secretkeybytes',64),('crypto_sign_bytes',64),('crypto_kx_publickeybytes',32),('crypto_kx_secretkeybytes',32),('crypto_kx_seedbytes',32),('crypto_kx_sessionkeybytes',32)]:
   f=getattr(self.s,n);f.argtypes=[];f.restype=C.c_size_t;assert f()==sz,(n,f())
  self.bind('crypto_aead_xchacha20poly1305_ietf_encrypt',[P,LP,P,L,P,L,P,P,P]); self.bind('crypto_aead_xchacha20poly1305_ietf_decrypt',[P,LP,P,P,L,P,L,P,P]);self.bind('crypto_sign_seed_keypair',[P,P,P]);self.bind('crypto_sign_detached',[P,LP,P,L,P]);self.bind('crypto_sign_verify_detached',[P,P,L,P]);self.bind('crypto_kx_seed_keypair',[P,P,P]);self.bind('crypto_kx_client_session_keys',[P,P,P,P,P]);self.bind('crypto_kx_server_session_keys',[P,P,P,P,P]);self.bind('randombytes_buf',[P,C.c_size_t],None)
 def bind(self,n,args,ret=C.c_int):
  f=getattr(self.s,n);f.argtypes=args;f.restype=ret
 def encrypt(self,k,n,aad,m):
  assert len(k)==32 and len(n)==24;out=A(len(m)+16);l=L();rc=self.s.crypto_aead_xchacha20poly1305_ietf_encrypt(out,C.byref(l),I(m),len(m),I(aad),len(aad),None,I(n),I(k));assert rc==0 and l.value==len(out);return bytes(out)
 def decrypt(self,k,n,aad,c):
  assert len(k)==32 and len(n)==24
  if len(c)<16:return None
  out=A(max(len(c)-16,1));l=L();rc=self.s.crypto_aead_xchacha20poly1305_ietf_decrypt(out,C.byref(l),None,I(c),len(c),I(aad),len(aad),I(n),I(k))
  if rc!=0:return None
  assert l.value==len(c)-16;return bytes(out[:l.value])
 def sign_keypair(self,seed):
  assert len(seed)==32;pk,sk=A(32),A(64);assert self.s.crypto_sign_seed_keypair(pk,sk,I(seed))==0;return bytes(pk),bytes(sk)
 def sign(self,sk,m):
  assert len(sk)==64;out=A(64);l=L();assert self.s.crypto_sign_detached(out,C.byref(l),I(m),len(m),I(sk))==0 and l.value==64;return bytes(out)
 def verify(self,pk,m,sig):
  return len(pk)==32 and len(sig)==64 and self.s.crypto_sign_verify_detached(I(sig),I(m),len(m),I(pk))==0
 def kx_pair(self,seed):
  assert len(seed)==32;pk,sk=A(32),A(32);assert self.s.crypto_kx_seed_keypair(pk,sk,I(seed))==0;return bytes(pk),bytes(sk)
 def kx(self,role,localpk,localsk,otherpk):
  assert role in ('client','server') and len(localpk)==len(localsk)==len(otherpk)==32
  rx,tx=A(32),A(32);f=getattr(self.s,f'crypto_kx_{role}_session_keys');rc=f(rx,tx,I(localpk),I(localsk),I(otherpk));return (bytes(rx),bytes(tx)) if rc==0 else None
 def nonce(self):
  b=A(24);self.s.randombytes_buf(b,24);return bytes(b)
def flip(s,i):return s[:i]+bytes([s[i]^1])+s[i+1:]
# Public vectors, not operational secrets. XChaCha is a deployed libsodium
# construction with an expired draft; it is not itself an IETF RFC.
AEAD={
 'source':'https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#appendix-A.3.1',
 'key':X('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f'),
 'nonce':X('404142434445464748494a4b4c4d4e4f5051525354555657'),
 'aad':X('50515253c0c1c2c3c4c5c6c7'),
 'message':X('4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e'),
 'cipher':X('bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e'+'c0875924c1c7987947deafd8780acf49')}
ED=[('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60','d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a','','e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'),('4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb','3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c','72','92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00'),('c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7','fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025','af82','6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a')]
def main():
 r=Reference();checks={}
 def ck(n,c):assert c,n;checks[n]=True
 k,n,a,m,c=[AEAD[x]for x in ['key','nonce','aad','message','cipher']]
 ck('xchacha_public_known_answer',r.encrypt(k,n,a,m)==c);ck('xchacha_public_decrypt',r.decrypt(k,n,a,c)==m)
 for name,kr,nr,ar,cr in [('wrong_key',flip(k,0),n,a,c),('wrong_nonce',k,flip(n,0),a,c),('wrong_aad',k,n,flip(a,0),c),('cipher_tamper',k,n,a,flip(c,0)),('tag_tamper',k,n,a,flip(c,len(c)-1)),('truncation',k,n,a,c[:-1]),('trailing_byte',k,n,a,c+b'0'),('short_tag',k,n,a,c[:15])]:ck('aead_'+name,r.decrypt(kr,nr,ar,cr)is None)
 # Additional independent implementation: cryptography uses its own backend.
 from cryptography import __version__ as crypto_version
 from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
 from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
 for j,(seed,pk,msg,sig) in enumerate(ED,1):
  seed,pk,msg,sig=map(X,(seed,pk,msg,sig));cp,sk=r.sign_keypair(seed);ck(f'ed25519_rfc8032_{j}_pub',cp==pk);ck(f'ed25519_rfc8032_{j}_signature',r.sign(sk,msg)==sig);ck(f'ed25519_rfc8032_{j}_verify',r.verify(pk,msg,sig));ck(f'ed25519_rfc8032_{j}_bad_sig',not r.verify(pk,msg,flip(sig,0)));ck(f'ed25519_rfc8032_{j}_bad_msg',not r.verify(pk,msg+b'0',sig));ck(f'ed25519_rfc8032_{j}_bad_key',not r.verify(flip(pk,1),msg,sig));ck(f'ed25519_rfc8032_{j}_short_sig',not r.verify(pk,msg,sig[:-1]));p=Ed25519PrivateKey.from_private_bytes(seed);ck(f'openssl_rfc8032_{j}_pub',p.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)==pk);ck(f'openssl_rfc8032_{j}_signature',p.sign(msg)==sig);Ed25519PublicKey.from_public_bytes(pk).verify(sig,msg);ck(f'openssl_rfc8032_{j}_verify',True)
 # Domain separation test demonstrates binding, not a chosen wire layout.
 seed=X(ED[0][0]);p,s=r.sign_keypair(seed);payload=b'synthetic-review';sig=r.sign(s,b'SECRET:test:receipt:v1\0'+payload);ck('receipt_exact_domain',r.verify(p,b'SECRET:test:receipt:v1\0'+payload,sig));ck('receipt_wrong_domain',not r.verify(p,b'SECRET:test:envelope:v1\0'+payload,sig));ck('receipt_wrong_content',not r.verify(p,b'SECRET:test:receipt:v1\0changed',sig))
 # crypto_kx directional symmetry; zero low-order peer must reject. This is
 # a capability probe, NOT an approved negotiation or forward secrecy.
 a_pk,a_sk=r.kx_pair(bytes(range(32)));b_pk,b_sk=r.kx_pair(bytes(range(32,64)));a=r.kx('client',a_pk,a_sk,b_pk);b=r.kx('server',b_pk,b_sk,a_pk);ck('kx_directional_tx_rx',a[1]==b[0] and a[0]==b[1]);ck('kx_keys_distinct',a[0]!=a[1]);ck('kx_client_zero_peer_refused',r.kx('client',a_pk,a_sk,b'\0'*32)is None);ck('kx_server_zero_peer_refused',r.kx('server',b_pk,b_sk,b'\0'*32)is None)
 # Public nonces only. Sample is not proof of randomness/uniqueness.
 nonces=[r.nonce()for _ in range(1024)];ck('nonce_draw_24byte_1024_distinct',len(set(nonces))==1024 and all(len(x)==24 for x in nonces));
 pkg=subprocess.run(['dpkg-query','-W','-f=${Version}','libsodium23'],capture_output=True,text=True).stdout
 result={'status':'REFERENCE_PROVIDER_ONLY','provider':{'version':r.version,'path':str(r.lib),'sha256':digest(r.lib.read_bytes()),'debian_package_version':pkg},'independent_ed25519_backend':crypto_version,'sources':[AEAD['source'],'https://www.rfc-editor.org/rfc/rfc8032.html#section-7.1','https://doc.libsodium.org/key_exchange','https://doc.libsodium.org/generating_random_data'],'checks':checks,'passed':len(checks),'actual_secret_adapter_tested':False,'real_keys':False,'network':False,'rng_sample_limit':'not proof of entropy or no reuse across VM restore'}
 (H/'REFERENCE-KAT.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(f'{len(checks)} reference controls passed; libsodium {r.version}, independent Ed25519 backend {crypto_version}')
if __name__=='__main__':main()
