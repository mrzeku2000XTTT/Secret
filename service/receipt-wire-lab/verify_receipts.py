"""Independent synthetic receipt verification and exact native two-leaf batch root.
No raw packet/salt/fixture private material leaves this test. Requires verified Ivy v2.
"""
import hashlib,json,os,pathlib,runpy,struct,subprocess,sys,tempfile
B=pathlib.Path(sys.argv[1]).resolve()
A=pathlib.Path(sys.argv[2]).resolve()
src=pathlib.Path(sys.argv[3]).resolve()
outer=sys.argv[4]
assert os.readlink('/proc/self/ns/net')!=outer
assert [r.split(':',1)[0].strip() for r in pathlib.Path('/proc/net/dev').read_text().splitlines()[2:]]==['lo']
H=lambda b:hashlib.sha256(b).digest()
assert H(A.read_bytes()).hex()=='b593ed047dc2f5b757601b45ba80ab91bc642cafd5b481e121347a074e592c5d'
pins={'review/reference_kat.py':'eee90c923abe2eb65e6550fc10fb64176c180d6bd321efefde79f80909e67d8d','review/wire_oracle.py':'07a1c2409eaaea4d4b5240cdc87734794fc64b04c2b9c59495a8881831405515','review-v2/verify_positive_v2.py':'3fab80fc40244aa2f134cdabc6fe2455cd88bb6254781311497d3dadd2180c17'}
for path,sha in pins.items():assert H((src/path).read_bytes()).hex()==sha
oracle=runpy.run_path(str(src/'review-v2/verify_positive_v2.py'),run_name='reviewed_public_fixture_oracle')
os.umask(0o077)
root=pathlib.Path(tempfile.mkdtemp(prefix='secret-ivy002-receipt-batch-',dir='/tmp'))
log=[]
def cli(r,a,x,t):
 p=subprocess.run([str(A),'--synthetic-local-v2-lab',str(root),r,a,str(x),str(t)],capture_output=True,timeout=30)
 assert p.returncode==0
 z=json.loads(p.stdout);assert z['ok'] and not z['anchorConfirmed'] and not z['networkContacted']
 log.append(p.stdout)
cli('admin','trust-init','-',1000)
for r in ('sender','recipient','worker'):cli(r,'init','-',1000)
roles=[('sender','recipient'),('recipient','sender'),('recipient','worker'),('worker','recipient'),('worker','recipient'),('recipient','worker'),('recipient','sender'),('sender','recipient')]
for i,(a,b) in enumerate(roles,1):
 cli(a,'send',i,1000+2*i);cli(b,'receive',i,1001+2*i)
for r in ('sender','recipient','worker'):cli(r,'status','-',1018)
(root/'process.log').write_bytes(b''.join(log))
verified=oracle['inspect'](root,1)
assert verified['actual_receipts']==2 and verified['sensitive_tokens_found']==0
packets={i:(root/f'message-{i}.bin').read_bytes() for i in (5,6,7,8)}
domain=H(b'SECRET-RECEIPT-WIRE-LAB-DOMAIN-V1')
leaves=[]
for slot,srcrole,dstrole in [(6,2,3),(8,1,2)]:
 w=packets[slot];n=w[124:148];c=w[152:-64]
 plain=oracle['ref'].decrypt(oracle['key'](srcrole,dstrole),n,w[:152],c)
 assert plain[:8]==b'SECRCP01' and len(plain)==168
 commitment,signature=plain[72:104],plain[104:168]
 oracle['ids'][srcrole].public_key().verify(signature,oracle['receipt_input'](commitment))
 salt=H(b'SECRET_RECEIPT_WIRE_LAB_BATCH_SALT_V1'+plain[8:40])
 leaves.append(H(b'SECRET_BATCH_LEAF_V1'+domain+commitment+signature+salt))
expected=H(b'SECRET_BATCH_ROOT_V1'+domain+struct.pack('<Q',2)+H(b'SECRET_BATCH_NODE_V1'+leaves[0]+leaves[1])).hex()
def packed(seq):return b''.join(struct.pack('<I',len(x))+x for x in seq)
def review(seq,ok=True):
 data=packed(seq)
 p=subprocess.run([str(B),'--synthetic-signed-receipt-batch'],input=data,capture_output=True,timeout=30)
 if not ok:assert p.returncode==2 and not p.stdout;return
 assert p.returncode==0
 j=json.loads(p.stdout);assert j=={'root':expected,'count':2,'syntheticSignedReceiptsVerified':True,'inclusionProofsVerified':2,'anchorConfirmed':False}
seq=[packets[i] for i in (5,6,7,8)]
review(seq)
changed=bytearray(seq[1]);changed[-1]^=1;review([seq[0],changed,*seq[2:]],False)
changed=bytearray(seq[0]);changed[152]^=1;review([changed,*seq[1:]],False)
review([seq[2],seq[1],seq[0],seq[3]],False)
review([seq[0],seq[1],seq[0],seq[1]],False)
review([seq[0],seq[1],seq[2],seq[3][:-1]],False)
print(json.dumps({'actual_native_v2_calls':len(log),'actual_signed_receipts_verified':2,'independently_verified_actual_batch_root':True,'native_membership_proofs':2,'native_receipt_wire_processes':6,'negative_controls':5,'known_sensitive_fixture_tokens_in_prior_checked_files':0,'external_network':False,'production_authorization':False,'anchor_confirmed':False},sort_keys=True))
