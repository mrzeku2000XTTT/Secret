#!/usr/bin/env python3
"""Independent native V3 signed-equivalence and learned/uninstalled floor regression.

No compiler/native build. Run only with coordinator-approved exact candidate binary.
Only this run's new random synthetic keys/roots, no network, no real credentials.
Raw keys/history/tickets/packets never appear in receipt or logs. All temporary roots
are removed in finally. Optional --outer-net pins caller's isolated network namespace.
"""
import argparse,copy,hashlib,json,os,shutil,stat,struct,subprocess,sys,tempfile
from pathlib import Path

def S(b):return hashlib.sha256(b).digest()
def U(n):return struct.pack('<Q',n)
def frame(pin):return b'SECRET-IVY-001-RECEIPT-V1'+U(len(pin))+pin
def rid(x):return bytes([x])*16
def exact_file(p,maxbytes):
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 with os.fdopen(fd,'rb')as f:
  st=os.fstat(f.fileno());assert stat.S_ISREG(st.st_mode)and st.st_size<=maxbytes
  raw=f.read(maxbytes+1);assert len(raw)==st.st_size
  return raw

def unique_admin_image(root):
 hits=[]
 for p in sorted(root.iterdir()):
  if not p.is_file() or p.is_symlink() or p.stat().st_size>4*1024*1024:continue
  b=exact_file(p,4*1024*1024);at=b.find(b'SECADM03')
  if at>=0:
   v=b[at:at+120]
   if len(v)==120 and S(v[:88])==v[88:]:hits.append(v)
 assert hits and len(set(hits))==1
 return hits[0]

def revoke(row,member):
 """Original policy: terminal tombstone generation+1, same signing pk,
 scope0, remove all pairs involving member, leave unrelated grants exactly."""
 n=copy.deepcopy(row);pk,g,sc,rv=n['members'][member];assert not rv and sc!=0
 n['members'][member]=(pk,g+1,0,True)
 n['pairs']={k:v for k,v in n['pairs'].items()if member not in k}
 return n

def encode_draft(workspace,revision,previous,row):
 ms=row['members'];ps=row['pairs']
 b=bytearray(b'SECIDV02'+workspace+U(revision)+previous+bytes([len(ms),len(ps)]))
 for m,(pk,g,sc,rv) in sorted(ms.items()):
  b+=m+pk+U(g)+bytes([sc,int(rv)])
 for (s,r),(sg,rg,key) in sorted(ps.items()):
  b+=s+r+U(sg)+U(rg)+key
 assert len(b)==66+58*len(ms)+80*len(ps)
 return bytes(b)
def extend(parent_raw,parent_rows,desired,ad,history,signer):
 prev=parent_rows[-1]['pin'];rev=parent_rows[-1]['revision']+1
 d=encode_draft(ad['workspace'],rev,prev,desired)
 pin=S(b'SECRET-IVY002-ADMIN-REGISTRY-V1'+U(len(d))+d)
 sig=signer.sign(frame(pin));assert len(sig)==64
 assert parent_raw[:8]==b'SECRGV03'and parent_raw[8]==rev-1 and parent_raw[9]==0
 raw=parent_raw[:8]+bytes([rev])+parent_raw[9:]+struct.pack('<I',len(d))+d+sig
 # Independent original canonical parse and Ed25519 verification of every row.
 rows=history(raw,ad['public'],ad['workspace'],parent_rows[0]['pin'])
 assert rows[:-1]==parent_rows and rows[-1]['pin']==pin
 assert rows[-1]['members']==desired['members'] and rows[-1]['pairs']==desired['pairs']
 return raw,rows
def make_ticket(ad,signer,request,row,issued,freshness):
 assert len(request)==106 and request[:8]==b'SECREQ03'and request[8:24]==ad['workspace']
 m,g,ch=request[24:40],request[40:72],request[74:106]
 assert (request[72],request[73])==(1,1) and any(ch)
 body=b'SECFRE03'+ad['workspace']+m+g+U(row['revision'])+row['pin']+ch+U(issued)+U(issued+60)
 assert len(body)==160
 commit=S(b'SECRET-IVY003-REGISTRY-FRESHNESS-V1'+U(len(body))+body)
 packet=body+signer.sign(frame(commit))
 # Independent verify canonical metadata, 60-second window and actual signature.
 freshness(packet,ad['public'],ad['workspace'],m,g,row['pin'],row['revision'],ch,issued)
 return packet

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument('binary');ap.add_argument('binary_sha256')
 ap.add_argument('--qa-source',default=str(Path(__file__).resolve().parent.parent/'prototype-v3'/'review-v3'))
 ap.add_argument('--outer-net',required=True)
 ap.add_argument('--output',required=True)
 args=ap.parse_args()
 qa=Path(args.qa_source).resolve(strict=True)
 sys.dont_write_bytecode=True;sys.path.insert(0,str(qa))
 from support import artifact,inventory,safe_write
 from provision_oracle import admin,history,freshness,endpoint_state
 from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
 # Pure local file commands only; enforce caller already placed us in a
 # separate OS network namespace with no non-loopback interface.
 assert os.readlink('/proc/self/ns/net')!=args.outer_net
 assert [r.split(':',1)[0].strip()for r in Path('/proc/net/dev').read_text().splitlines()[2:]]==['lo']
 assert not any(r.split()[1]=='00000000'for r in Path('/proc/net/route').read_text().splitlines()[1:]if r.split())
 binary=artifact(args.binary,args.binary_sha256)
 os.umask(0o077)
 roots={r:Path(tempfile.mkdtemp(prefix='secret-ivy003-floor-qa-'+r+'-',dir='/tmp'))for r in ('admin','sender','recipient','worker')}
 for p in roots.values():assert stat.S_IMODE(p.stat().st_mode)==0o700
 calls=0;refusals=0;checks=[]
 def ck(label,cond):assert cond,label;checks.append(label)
 def snapshot():
  # Inventory includes physical mode/owner/inode/mtime and exact file hashes,
  # all private to this in-memory test; never output the inventory or pins.
  return {k:inventory(p)for k,p in roots.items()}
 def run(argv,label,expected=True):
  nonlocal calls,refusals
  p=subprocess.run([str(binary),*map(str,argv)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
  calls+=1
  if not expected:
   refusals+=1
   ck(label+' exit refused',p.returncode==2 and not p.stdout.strip())
   # No stdout/stderr contents are retained in this receipt.
   return None
  ck(label+' exit okay',p.returncode==0)
  try:out=json.loads(p.stdout)
  except Exception:raise AssertionError(label+' JSON invalid')from None
  ck(label+' response okay',out.get('ok')is True)
  for key in ('anchorConfirmed','networkContacted','walletUsed','productionAuthenticated','apiDeployed','fullWorkspaceRollbackProtected'):
   if key in out:ck(label+' '+key+' false',out[key]is False)
  return out
 def endpoint(role,action,slot='-',expected=True,now=1000):
  return run(['--synthetic-endpoint-v3-lab',roots[role],action,slot,now],role+' '+action,expected)
 def refuse(role,action,label,slot='-'):
  before=snapshot()
  endpoint(role,action,slot,False)
  ck(label+' exact unchanged physical inventory',snapshot()==before)
 def replace_ingress(role,name,raw):
  assert name in ('freshness.bin','registry-update.bin')
  p=roots[role]/name
  if p.exists():
   assert p.is_file()and not p.is_symlink()
   p.unlink()
  safe_write(p,raw)
 def read_state(role):
  return endpoint_state(exact_file(roots[role]/'endpoint.state',4*1024*1024))
 def floor(role,installed,required):
  before=snapshot();status=endpoint(role,'status')
  ck(role+' status physically read-only',snapshot()==before)
  state=read_state(role)
  ck(role+' exact installed and required rev',state['installedRevision']==installed['revision']and state['requiredRevision']==required['revision']and status['installedRevision']==installed['revision']and status['requiredRevision']==required['revision'])
  ck(role+' exact persisted and visible rev pins',state['installedPin']==installed['pin']and state['requiredPin']==required['pin']and status['installedPin']==installed['pin'].hex()and status['requiredPin']==required['pin'].hex())
  ck(role+' readiness reports equality only',status['installedMatchesRequired']==(installed['pin']==required['pin']))
  ck(role+' retained signed floor authentic',state['requiredRevision']==1 or bool(state['ticket']))
  return status
 try:
  run(['--synthetic-endpoint-v3-provision-lab',roots['admin'],roots['sender'],roots['recipient'],roots['worker'],1000],'local independent synthetic provision')
  endpoint('sender','challenge-send',1)
  request=exact_file(roots['sender']/'challenge.request',106)
  run(['--synthetic-endpoint-v3-admin-lab',roots['admin'],roots['sender'],'issue',1000],'native genesis issue')
  ad=admin(unique_admin_image(roots['admin']));signer=Ed25519PrivateKey.from_private_bytes(ad['seed'])
  source=exact_file(roots['sender']/'registry-update.bin',222000)
  genesis=history(source,ad['public'],ad['workspace'],request[40:72])
  ck('actual original signed genesis only',len(genesis)==1)
  g=genesis[0];assert g['members'][rid(1)][2]==1 and g['members'][rid(2)][2]==3 and g['members'][rid(3)][2]==2
  # Two valid admin-signed, policy-valid alternative histories with common genesis.
  a2,ra2=extend(source,genesis,revoke(g,rid(3)),ad,history,signer)
  b2,rb2=extend(source,genesis,revoke(g,rid(2)),ad,history,signer)
  a3,ra3=extend(a2,ra2,ra2[-1],ad,history,signer)
  a4,ra4=extend(a3,ra3,ra3[-1],ad,history,signer)
  b3,rb3=extend(b2,rb2,revoke(rb2[-1],rid(3)),ad,history,signer)
  A2,B2,A3,B3,A4=ra2[-1],rb2[-1],ra3[-1],rb3[-1],ra4[-1]
  ck('valid signed fork and honest descendant genuinely differ',A2['pin']!=B2['pin'] and A3['pin']!=B3['pin'])
  # Learn exact signed A2 floor without A2 history availability.
  replace_ingress('sender','freshness.bin',make_ticket(ad,signer,request,A2,1000,freshness))
  endpoint('sender','expect');floor('sender',g,A2)
  refuse('sender','install','missing exact A2 distribution')
  refuse('sender','send','learned newer floor blocks old installed history',1)
  for row,label in [(B2,'same revision signed equivocation'),(B3,'higher signed incompatible fork while learned floor uninstalled'),(A3,'honest higher signed descendant conservatively blocked until floor installed')]:
   replace_ingress('sender','freshness.bin',make_ticket(ad,signer,request,row,1000,freshness))
   refuse('sender','expect',label);floor('sender',g,A2)
  # The exact retained floor can be installed even after hostile ingress
  # attempts; no need to reset trust or provision. Restore matching byte files.
  replace_ingress('sender','freshness.bin',make_ticket(ad,signer,request,A2,1000,freshness))
  endpoint('sender','expect')
  replace_ingress('sender','registry-update.bin',a2)
  endpoint('sender','install');floor('sender',A2,A2)
  # Owned disposable clone of the exact A2 state/anchor: test later
  # equivocation without poisoning the honest-path verification below.
  fork=Path(tempfile.mkdtemp(prefix='secret-ivy003-floor-qa-fork-',dir='/tmp'));roots['sender-fork']=fork
  shutil.copytree(roots['sender'],fork,dirs_exist_ok=True,copy_function=shutil.copy2,symlinks=True)
  ck('separate fork test root exact anchor',exact_file(fork/'endpoint.anchor',136)==exact_file(roots['sender']/'endpoint.anchor',136))
  replace_ingress('sender-fork','freshness.bin',make_ticket(ad,signer,request,B3,1000,freshness))
  endpoint('sender-fork','expect');floor('sender-fork',A2,B3)
  replace_ingress('sender-fork','registry-update.bin',b3)
  refuse('sender-fork','install','learned B3 cannot replace authenticated installed A2 prefix')
  refuse('sender-fork','send','incompatible higher signed floor cannot authorize',1)
  for row,label in [(A3,'same revision signed honest-branch alternative denied after B3 floor learned'),(A4,'higher valid honest descendant cannot skip uninstalled B3 floor')]:
   replace_ingress('sender-fork','freshness.bin',make_ticket(ad,signer,request,row,1000,freshness))
   refuse('sender-fork','expect',label);floor('sender-fork',A2,B3)
  # Honest continuation succeeds on original exact A2 root.
  replace_ingress('sender','freshness.bin',make_ticket(ad,signer,request,A3,1000,freshness))
  endpoint('sender','expect');floor('sender',A2,A3)
  replace_ingress('sender','registry-update.bin',a3)
  endpoint('sender','install');floor('sender',A3,A3)
  out=endpoint('sender','send',1)
  ck('honest exact A3 continuation delivers one new local synthetic message',out['authenticatedMessages']==1 and out['freshnessUsed'] is True and out['challengePending'] is False and (roots['sender']/'message-1.bin').is_file())
  # No raw message/inventory/state or ephemeral public/secret key is returned.
  result={'scope':'synthetic-only genuine independently generated admin-signed equivocation and floor regression; no provider/wallet/production authority','binarySha256':args.binary_sha256,'processCalls':calls,'expectedRefusals':refusals,'checks':len(checks),'checkLabels':checks,'honestSkippedRevisionLivenessLimitation':True,'forkAfterLearnedFloorCannotAuthorize':True,'completeRootRollbackProtected':False,'networkContacted':False}
  Path(args.output).write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
  print(json.dumps({k:v for k,v in result.items()if k!='checkLabels'},sort_keys=True))
 finally:
  for p in roots.values():shutil.rmtree(p)
if __name__=='__main__':main()

