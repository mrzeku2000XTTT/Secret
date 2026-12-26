#!/usr/bin/env python3
"""Narrow actual admin recovery test against pinned synthetic endpoint release.
Safe abandoned-marker fixtures are deliberately written, not a SIGKILL claim.
No keys, private state hashes, raw signed packets, or task data in receipt."""
import argparse,hashlib,json,os,shutil,stat,subprocess,tempfile
from pathlib import Path
PIN="56df5986eacda91430d1b2c8d1f7cfcf9e0aa3a1282af640fab54bde222b5279"
PREFIX="secret-ivy003-admin-recovery-"
NOW=1001
def sha(raw):return hashlib.sha256(raw).hexdigest()
def counters():
 return {x.split(':',1)[0].strip():[int(v)for v in x.split(':',1)[1].split()]for x in Path('/proc/net/dev').read_text().splitlines()[2:]if ':'in x}
def run(a,roots):
 binary=a.binary.resolve(strict=True);assert sha(binary.read_bytes())==PIN
 n0=counters();assert set(n0)=={'lo'}and all(v==0 for v in n0['lo']);uid=os.geteuid()
 groups=[];calls=0
 def rec(label,**kw):groups.append(dict(case=label,**kw));print("PASS",label,flush=True)
 def own(label):
  p=Path(tempfile.mkdtemp(prefix=PREFIX+label+'-',dir='/tmp'));roots.append(p);p.chmod(0o700);return p
 def write(p,raw):
  fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
  with os.fdopen(fd,'wb')as f:f.write(raw);f.flush();os.fsync(f.fileno())
 def inv(p):
  out={}
  for q in sorted(p.iterdir()):
   s=q.lstat();assert stat.S_ISREG(s.st_mode)and not q.is_symlink()and s.st_uid==uid and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1
   # Compare private bytes *in memory*. Do not print, hash or persist them.
   out[q.name]=(stat.S_IMODE(s.st_mode),s.st_uid,s.st_nlink,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,q.read_bytes())
  return out
 def same(p,old):
  assert inv(p)==old,"private inventory changed"
 def invoke(args,ok=True,error=None):
  nonlocal calls
  calls+=1;r=subprocess.run([str(binary),*map(str,args)],capture_output=True,timeout=45)
  if not ok:
   assert r.returncode==2 and r.stdout==b'',"native failure response differed"
   assert r.stderr.startswith(b'Secret synthetic endpoint refusal:'),"native refusal text differed"
   if error is not None:assert (b': '+error.encode())in r.stderr,"unexpected native refusal category"
   return None
  assert r.returncode==0 and r.stderr==b'',"native expected success refused"
  try:q=json.loads(r.stdout)
  except Exception:raise AssertionError("invalid native JSON")from None
  assert q.get('ok')is True
  for k in ('networkContacted','walletUsed','anchorConfirmed','productionAuthenticated','apiDeployed','fullWorkspaceRollbackProtected'):
   if k in q:assert q[k]is False,"unexpected authority flag"
  return q
 def admin(p,action,arg='-',now=NOW,ok=True,error=None,mode='lab'):
  flags=[f'--synthetic-endpoint-v3-admin-{mode}',p,arg,action]+([now]if mode=='lab'else[])
  return invoke(flags,ok,error)
 def endpoint(p,action,slot='-',now=NOW):
  return invoke(['--synthetic-endpoint-v3-lab',p,action,slot,now])
 def workspace(label):
  ps=[own(label+'-'+r)for r in ('admin','sender','recipient','worker')]
  q=invoke(['--synthetic-endpoint-v3-provision-lab',*ps,1000]);assert q['revision']==1 and q['action']=='provision'
  for p in ps:assert stat.S_IMODE(p.stat().st_mode)==0o700 and p.stat().st_uid==uid;inv(p)
  return ps
 def report(q,ref,op,recovered):
  assert q['schema']=='secret-local-admin-v3'and q['action']==op and q['revision']==ref['revision']and q['pin']==ref['pin']and q['recoveredPending']is recovered
 def clone_admin(src,label):
  p=own(label)
  for name in ('admin.anchor','admin.state','.secret.lock'):write(p/name,(src/name).read_bytes())
  return p
 def add_temp(p):write(p/'.secret.pending',b'LOCAL-SYNTHETIC-ADMIN-RECOVERY-PUBLIC-FIXTURE-V1')
 A=workspace('A');B=workspace('B');ap,sender,*_ = A;bp=B[0]
 status=admin(ap,'status');assert status['revision']==1 and status['recoveredPending']is False
 foreign=admin(bp,'status');assert foreign['revision']==1 and foreign['pin']!=status['pin']
 A0=inv(ap);B0=[inv(p)for p in B]
 # A genuine request exists, but issuing during pending must not publish
 # any freshness or history bytes. No message is sent.
 endpoint(sender,'challenge-send','1');sender0=inv(sender)
 assert 'challenge.request'in sender0 and 'freshness.bin'not in sender0 and 'registry-update.bin'not in sender0
 add_temp(ap);pending=inv(ap)
 report(admin(ap,'status'),status,'status',False);same(ap,pending)
 rec('actual-admin-status-preserves-safe-pending-file',sameRevision=True,samePublicPin=True,allNamesBytesMetadataUnchanged=True)
 admin(ap,'issue',sender,ok=False,error='Storage');same(ap,pending);same(sender,sender0)
 admin(ap,'revoke','recipient',ok=False,error='Storage');same(ap,pending)
 rec('valid-target-issue-and-revoke-blocked-by-pending',noFreshnessPublished=True,noRegistryUpdate=True,noRevisionAdvance=True)
 admin(ap,'recover',now=999,ok=False,error='Clock');same(ap,pending)
 admin(ap,'recover',ok=False,error='Trust',mode='runtime');same(ap,pending)
 rec('wrong-time-and-mode-recover-refused',allPrivateBytesUnchanged=True)
 report(admin(ap,'recover'),status,'recover',True);same(ap,A0);same(sender,sender0)
 report(admin(ap,'status'),status,'status',False);same(ap,A0)
 report(admin(ap,'recover'),status,'recover',False);same(ap,A0)
 rec('explicit-admin-recover-removes-only-physical-temp',repeatedNoop=True,noSigningOrRegistryChange=True,oldRevisionAndPublicPinPreserved=True,otherRootUnchanged=True)
 # Genuine independent-root state/anchor substitutions in disposable clones.
 # These are not fabricated signed histories or raw secret logs.
 for case in ('missing-anchor','foreign-anchor','foreign-state','missing-lock'):
  p=clone_admin(ap,case);add_temp(p);anchor=p/'admin.anchor';state=p/'admin.state'
  if case=='missing-anchor':anchor.unlink();expected='Storage'
  elif case=='foreign-anchor':anchor.unlink();write(anchor,(bp/'admin.anchor').read_bytes());expected='Trust'
  elif case=='foreign-state':state.unlink();write(state,(bp/'admin.state').read_bytes());expected='Trust'
  else:(p/'.secret.lock').unlink();expected='Storage'
  old=inv(p);admin(p,'status',ok=False,error=expected);same(p,old)
  admin(p,'recover',ok=False,error=expected);same(p,old)
  assert (p/'.secret.pending').exists()
  if case=='missing-lock':assert not(p/'.secret.lock').exists()
  rec(case+'-refuses-status-and-explicit-recover',physicalPendingPreserved=True,allPrivateBytesUnchanged=True)
 # Exact actual endpoint masquerading as admin cannot use admin's cleanup.
 p=own('endpoint-as-admin')
 for name in ('endpoint.anchor','endpoint.state','.secret.lock'):write(p/name,(sender/name).read_bytes())
 add_temp(p);old=inv(p)
 admin(p,'status',ok=False,error='Storage');same(p,old)
 admin(p,'recover',ok=False,error='Storage');same(p,old)
 rec('actual-endpoint-root-refuses-admin-inspection-and-cleanup',physicalPendingPreserved=True)
 for p,old in zip(B,B0):same(p,old)
 same(ap,A0);same(sender,sender0)
 n1=counters();assert n1==n0
 return dict(scope='Actual independent native admin status/explicit recovery using isolated synthetic roots and intentionally created safe physical marker, no crash claim',binarySHA=PIN,processCalls=calls,groups=len(groups),passed=len(groups),cases=groups,actualForeignAnchorFromDistinctProvisionedWorkspace=True,privateBytesComparedOnlyInMemory=True,privateRawDataOrHashesReported=False,allOriginalPrivateRecordsUnchanged=True,actualOwnUid=uid,rootMode='0700',fileMode='0600',networkBefore=n0,networkAfter=n1,noMessageDeliveryOrSettlement=True,currentAuthority=False)
if __name__=='__main__':
 ap=argparse.ArgumentParser();ap.add_argument('--binary',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);a=ap.parse_args();assert not a.out.exists()
 roots=[]
 try:z=run(a,roots);a.out.write_text(json.dumps(z,indent=2,sort_keys=True)+'\n');print('PASS native admin groups',z['passed'],'calls',z['processCalls'])
 finally:
  for p in reversed(roots):
   assert p.parent==Path('/tmp')and p.name.startswith(PREFIX)
   if p.is_symlink():p.unlink()
   elif p.is_dir():shutil.rmtree(p)
