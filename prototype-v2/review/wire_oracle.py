#!/usr/bin/env python3
"""Independent canonical envelope/receipt reference KAT for local synthetic
Secret suite xchacha/ed25519. Not product implementation, no live keys."""
import struct,json,hashlib
from pathlib import Path
from reference_kat import Reference,AEAD,ED
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
H=Path(__file__).resolve().parent
SIG_DOMAIN=b'SECRET-IVY-001-AEAD-SIG-V1';RECEIPT_DOMAIN=b'SECRET-IVY-001-RECEIPT-V1'
U64=lambda x:struct.pack('<Q',x);U32=lambda x:struct.pack('<I',x)
def signature_input(nonce,aad,cipher):return SIG_DOMAIN+nonce+U64(len(aad))+aad+U64(len(cipher))+cipher
def receipt_input(commit):return RECEIPT_DOMAIN+U64(len(commit))+commit
def frame_header(workspace,task,message,sender,recipient,correlation,sequence,expiry,nonce,plainlen,kind=1):
 assert all(len(x)==16 for x in [workspace,task,message,sender,recipient,correlation]);assert len(nonce)==24 and 0<=plainlen<=65536
 return b'SECRETV1'+bytes([1,1,kind,0])+workspace+task+message+sender+recipient+correlation+U64(sequence)+U64(expiry)+nonce+U32(plainlen)
def decode_header(aad):
 assert len(aad)==152 and aad[:8]==b'SECRETV1' and aad[8:10]==b'\1\1' and aad[11]==0
 ids=[aad[i:i+16]for i in range(12,108,16)];seq,exp=struct.unpack('<QQ',aad[108:124]);return {'version':aad[8],'suite':aad[9],'kind':aad[10],'ids':[x.hex()for x in ids],'seq':seq,'expiry':exp,'nonce':aad[124:148].hex(),'length':struct.unpack('<I',aad[148:])[0]}
def fixture():
 r=Reference();key=AEAD['key'];nonce=AEAD['nonce'];seed=bytes.fromhex(ED[0][0]);sk=Ed25519PrivateKey.from_private_bytes(seed);pk=sk.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw);assert pk==bytes.fromhex(ED[0][1]);plaintext=b'SYNTHETIC_SECRET_REVIEW_ONLY\x00\xff';header=frame_header(*[bytes([x])*16 for x in [1,2,3,4,5,0]],1,2_000_000_000,nonce,len(plaintext));assert len(header)==152
 cipher=r.encrypt(key,nonce,header,plaintext);transcript=signature_input(nonce,header,cipher);sig=sk.sign(transcript);assert r.verify(pk,transcript,sig);commit=hashlib.sha256(b'SECRET-IVY-001_PUBLIC_SYNTHETIC_RECEIPT_REVIEW_ONLY').digest();rsig=sk.sign(receipt_input(commit));assert r.verify(pk,receipt_input(commit),rsig)
 wire=header+cipher+sig;assert len(wire)==232+len(plaintext)
 return {'scope':'PUBLIC_KNOWN_SYNTHETIC_VECTOR_ONLY','key':key.hex(),'seed':seed.hex(),'sender_public':pk.hex(),'nonce':nonce.hex(),'plaintext':plaintext.hex(),'header':header.hex(),'header_decoded':decode_header(header),'ciphertext':cipher.hex(),'signature_input':transcript.hex(),'signature':sig.hex(),'wire':wire.hex(),'wire_sha256':hashlib.sha256(wire).hexdigest(),'receipt_commitment_for_signature_KAT_only':commit.hex(),'receipt_signature':rsig.hex(),'receipt_signature_input':receipt_input(commit).hex(),'actual_blood_adapter':False,'actual_protocol_receipt_semantics':False}
if __name__=='__main__':
 f=fixture();(H/'WIRE-KAT.json').write_text(json.dumps(f,indent=2,sort_keys=True)+'\n');print('independent synthetic actual wire and receipt signature fixture:',f['wire_sha256'])
