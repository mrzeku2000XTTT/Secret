#!/usr/bin/env python3
"""Independent real native v3 status/recovery and private POSIX controls.
No real key or network. Test-only process-kill hooks, not hardware power loss."""
import argparse,errno,hashlib,json,os,select,signal,stat,subprocess,tempfile,shutil,time
from pathlib import Path
H=Path(__file__).resolve().parent
S=lambda b:hashlib.sha256(b).hexdigest()
sha=lambda p:S(p.read_bytes())
def net():
 return {line.split(':',1)[0].strip():[int(v)for v in line.split(':',1)[1].split()]for line in Path('/proc/net/dev').read_text().splitlines()[2:]if ':'in line}
def run(a,roots):
 results=[];uid=os.geteuid();n0=net();assert set(n0)=={'lo'}and all(v==0 for v in n0['lo'])
 kat=json.loads((H/'KAT-WIRE.json').read_text());wire=bytes.fromhex(kat['wireHex']);assert S(wire)==kat['wireSHA256']
 def own(label):
  p=Path(tempfile.mkdtemp(prefix='secret-ivy003-durable-'+label+'-'));roots.append(p);p.chmod(0o700);return p
 def inventory(p):
  out={}
  for q in sorted(p.iterdir()):
   s=q.lstat();d=dict(mode=oct(stat.S_IMODE(s.st_mode)),uid=s.st_uid,nlink=s.st_nlink,inode=s.st_ino,mtime=s.st_mtime_ns,ctime=s.st_ctime_ns)
   if q.is_symlink():d['symlink']=str(q.readlink())
   elif stat.S_ISREG(s.st_mode):d.update(sha256=sha(q),bytes=s.st_size)
   elif stat.S_ISDIR(s.st_mode):d['dir']=True
   out[q.name]=d
  return out
 def pin(p):return S(json.dumps(inventory(p),sort_keys=True,separators=(',',':')).encode())
 def rec(label,**kw):results.append(dict(case=label,**kw));print('PASS',label,flush=True)
 def probe(p,cmd,want,rc=0):
  x=subprocess.run([str(a.probe),str(p),cmd],capture_output=True,timeout=30)
  assert x.returncode==rc and x.stdout==b'' and x.stderr.decode().strip()==want,(cmd,rc,x.returncode,x.stdout,x.stderr)
  return want
 def unchanged(p,cmd,want,rc=0):
  old=inventory(p);probe(p,cmd,want,rc);assert inventory(p)==old;return S(json.dumps(old,sort_keys=True,separators=(',',':')).encode())
 def private(p):
  s=p.lstat();assert stat.S_ISDIR(s.st_mode)and s.st_uid==uid and stat.S_IMODE(s.st_mode)==0o700
  for q in p.iterdir():
   t=q.lstat();assert stat.S_ISREG(t.st_mode)and t.st_uid==uid and stat.S_IMODE(t.st_mode)==0o600 and t.st_nlink==1
 def write(p,b):
  fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
  with os.fdopen(fd,'wb')as f:f.write(b);f.flush();os.fsync(f.fileno())
 def setup(label):
  p=own(label);probe(p,'init','INIT');private(p);return p
 def barrier(c,stream,line):
  assert select.select([stream],[],[],20)[0]
  assert stream.readline().decode().strip()==line and c.poll()is None
 def kill(c):
  assert c.poll()is None;c.kill();assert c.wait(timeout=10)==-signal.SIGKILL
 def start(p,cmd):
  c=subprocess.Popen([str(a.probe),str(p),cmd],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
  barrier(c,c.stderr,'BARRIER '+cmd);return c
 # Empty status never creates a lock. Existing records beside absent lock
 # also cannot be silently reprovisioned. Root names remain v3 only.
 p=own('empty');assert not list(p.iterdir())
 for cmd in ('status','send','recover'):unchanged(p,cmd,'OPEN_Missing',2)
 assert not list(p.iterdir());rec('empty-read-write-recover-no-lock-creation')
 p=own('preexisting');write(p/'unexpected.bin',b'public synthetic')
 unchanged(p,'init','OPEN_Existing',2);assert not(p/'.secret.lock').exists();rec('explicit-create-refuses-nonempty-missing-lock')
 p=own('preexisting-temp');write(p/'.secret.pending',b'public synthetic temp')
 unchanged(p,'init','OPEN_Pending',2);unchanged(p,'status','OPEN_Missing',2);assert not(p/'.secret.lock').exists();rec('unlocked-temp-never-cleaned-or-locked')
 base=setup('baseline');old=(base/'agent.ledger').read_bytes()
 assert (base/'provision.private').read_bytes()==bytes([165])*64
 assert (base/'.secret.lock').read_bytes()==b''
 b0=unchanged(base,'status','STATUS 0');unchanged(base,'read-only-negative','READ_ONLY_REFUSED_WRITES');unchanged(base,'write-cleanup-negative','WRITE_REFUSED_RECOVER')
 unchanged(base,'init','PROVISION_Existing',2);unchanged(base,'recover','RECOVER removed=false')
 rec('private-provision-cas-and-read-only-token-refuses-replace-publish-recover',owner=uid,rootMode='0700',fileMode='0600',singleLink=True,inventoryPin=b0,rawProvisionPrinted=False)
 probe(base,'send','SEND duplicate=false');new=(base/'agent.ledger').read_bytes()
 assert old!=new and wire in new and (base/'relay.bin').read_bytes()==wire
 unchanged(base,'send','SEND duplicate=true');unchanged(base,'status','STATUS 1')
 # Test-only fixtures are reviewed synthetic encrypted journal images.
 fixtures=own('fixtures');f0=fixtures/'prior.bin';f1=fixtures/'next.bin';write(f0,old);write(f1,new)
 p=setup('lost-lock');(p/'.secret.lock').unlink();b=pin(p)
 unchanged(p,'status','OPEN_Missing',2);unchanged(p,'recover','OPEN_Missing',2);unchanged(p,'init','OPEN_Existing',2)
 rec('lost-lock-with-existing-durable-records-refused',inventoryPin=b)
 # Actual stable boundary crash with the exact same bridge compiled with
 # test-only barriers: first temp must survive every readonly status.
 for step in (1,2,3,4):
  p=setup('kill-'+str(step));c=subprocess.Popen([str(a.crash),str(p),str(f0),str(f1),str(step)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
  try:
   barrier(c,c.stdout,'BARRIER '+str(step));kill(c)
  finally:
   if c.poll()is None:c.kill();c.wait()
  assert (p/'agent.ledger').read_bytes()==(old if step==1 else new)
  pending=p/'.secret.pending';assert pending.exists()==(step==1)
  before=inventory(p);status='STATUS '+('0'if step==1 else'1')
  unchanged(p,'status',status);unchanged(p,'read-only-negative','READ_ONLY_REFUSED_WRITES')
  if step==1:
   assert pending.read_bytes()==new
   unchanged(p,'send','OPEN_Pending',2);unchanged(p,'init','OPEN_Pending',2)
   probe(p,'recover','RECOVER removed=true')
   assert inventory(p)=={k:v for k,v in before.items()if k!='.secret.pending'}
   unchanged(p,'recover','RECOVER removed=false');probe(p,'send','SEND duplicate=false')
  else:
   unchanged(p,'recover','RECOVER removed=false');probe(p,'send','SEND duplicate=true')
  assert (p/'agent.ledger').read_bytes()==new and (p/'relay.bin').read_bytes()==wire
  unchanged(p,'send','SEND duplicate=true');private(p)
  rec('real-sigkill-stable-boundary-'+str(step),killExit=-signal.SIGKILL,oldOrNew='old'if step==1 else'new',readOnlyStatusPreservedAllBytes=True,physicalPendingBeforeStatus=step==1,cleanupOnlyExplicit=step==1,finalOneEventExactWire=True)
 # Read sessions coexist, all mutation/recovery lock attempts are Busy.
 p=setup('shared-read');before=inventory(p);c=start(p,'hold-read')
 try:
  unchanged(p,'status','STATUS 0');unchanged(p,'send','OPEN_Busy',2);unchanged(p,'recover','OPEN_Busy',2)
  kill(c);assert inventory(p)==before
 finally:
  if c.poll()is None:c.kill();c.wait()
 unchanged(p,'status','STATUS 0');rec('shared-read-lock-no-writer-or-recover')
 p=setup('exclusive-write');before=inventory(p);c=start(p,'hold-write')
 try:
  unchanged(p,'status','OPEN_Busy',2);unchanged(p,'send','OPEN_Busy',2);unchanged(p,'recover','OPEN_Busy',2);kill(c)
 finally:
  if c.poll()is None:c.kill();c.wait()
 assert inventory(p)==before;unchanged(p,'status','STATUS 0');rec('exclusive-write-lock-read-refused-no-mutation')
 # Pending shape is safe but caller's bounded synthetic local identity is not.
 p=setup('unverified-recover');write(p/'.secret.pending',new)
 (p/'provision.private').write_bytes(bytes([166])*64)
 unchanged(p,'recover','PROVISION_IDENTITY',2);assert (p/'.secret.pending').read_bytes()==new
 rec('unauthorized-logical-recover-leaves-safe-temp')
 # Deterministic same-UID non-cooperating pointer fault solely in own root:
 # explicit recovery must not unlink a substitute inode observed after open.
 p=setup('pending-substituted');pending=p/'.secret.pending';write(pending,new)
 c=start(p,'recover-hold')
 try:
  prev=pending.stat().st_ino;pending.rename(p/'prior-temp.bin');write(pending,new)
  assert pending.stat().st_ino!=prev
  before=inventory(p);out,err=c.communicate(input=b'go',timeout=20)
  assert c.returncode==2 and out==b''and err.strip()==b'RECOVER_Stale'and inventory(p)==before
 finally:
  if c.poll()is None:c.kill();c.wait()
 # New explicit authorized session may remove the new safe temp, not old file.
 probe(p,'recover','RECOVER removed=true');assert (p/'prior-temp.bin').read_bytes()==new
 rec('recover-refuses-changed-pending-inode',oldSubstitutePreserved=True)
 # No-follow, owner/mode and singleton link validation at every reserved path.
 for kind in ('mode','symlink','hardlink','directory'):
  p=setup('pending-'+kind);q=p/'.secret.pending'
  if kind=='directory':q.mkdir(mode=0o700)
  else:
   write(q,new)
   if kind=='mode':q.chmod(0o644)
   elif kind=='hardlink':os.link(q,p/'other.bin')
   else:q.unlink();q.symlink_to(f1)
  expected='OPEN_Corrupt';target_before=sha(f1)
  unchanged(p,'status',expected,2);unchanged(p,'recover',expected,2);unchanged(p,'send',expected,2)
  assert sha(f1)==target_before
  rec('unsafe-pending-'+kind,allModesRefuse=True,targetUnchanged=True)
 for kind in ('mode','symlink','hardlink','nonempty'):
  p=setup('lock-'+kind);q=p/'.secret.lock'
  if kind=='mode':q.chmod(0o644)
  elif kind=='hardlink':os.link(q,p/'other.bin')
  elif kind=='nonempty':q.write_bytes(b'x')
  else:q.unlink();q.symlink_to(f1)
  target_before=sha(f1);unchanged(p,'status','OPEN_Permission',2);unchanged(p,'recover','OPEN_Permission',2);assert sha(f1)==target_before
  rec('unsafe-lock-'+kind,targetUnchanged=True)
 for kind in ('mode','symlink','hardlink'):
  p=setup('provision-'+kind);q=p/'provision.private';write(p/'.secret.pending',new)
  if kind=='mode':q.chmod(0o644)
  elif kind=='hardlink':os.link(q,p/'other.bin')
  else:q.unlink();q.symlink_to(f1)
  target_before=sha(f1);unchanged(p,'status','PROVISION_Corrupt',2);unchanged(p,'recover','PROVISION_Corrupt',2);assert sha(f1)==target_before
  rec('unsafe-provision-'+kind,cleanupNotAuthorized=True,targetUnchanged=True)
 p=own('root-mode');p.chmod(0o755);probe(p,'status','OPEN_Permission',2);probe(p,'init','OPEN_Permission',2);assert not list(p.iterdir());p.chmod(0o700)
 p=own('root-symlink');p.rmdir();p.symlink_to(base,target_is_directory=True);before=inventory(base)
 probe(p,'status','OPEN_Permission',2);probe(p,'init','OPEN_Permission',2);assert inventory(base)==before
 # Invalid v2-shaped path does not refer to prior actual fixtures.
 probe(Path('/tmp/secret-ivy002-v3-format-control-only'),'status','OPEN_Path',2);rec('wrong-root-mode-symlink-and-v2-prefix-refused')
 p=own('other-uid');skip=False;err=None
 try:os.chown(p,65534,-1)
 except OSError as e:assert e.errno in (errno.EPERM,errno.EACCES,errno.EINVAL);skip=True;err=e.errno
 else:
  assert p.lstat().st_uid!=uid;probe(p,'init','OPEN_Permission',2);p.rmdir();roots.remove(p)
 rec('different-owner-capability',actualOwnUid=uid,skippedForeignUid=skip,errno=err)
 n1=net();assert n1==n0
 return dict(scope='Actual isolated native Blood v3 status/recovery primitives, test-only synthetic identity and process SIGKILL; no production keys, provider, hardware-power-loss guarantee, or whole-root rollback claim',nativeBinarySHA=sha(a.probe),testOnlyCrashDriverSHA=sha(a.crash),wireSHA=S(wire),priorJournalSHA=S(old),nextJournalSHA=S(new),groups=len(results),passed=len(results)-int(skip),skipped=int(skip),results=results,networkBefore=n0,networkAfter=n1,physicalStatusNeverCreatesLockOrDeletesPending=True,actualForeignUidRefusal=not skip,currentAuthority=False)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--probe',type=Path,required=True);p.add_argument('--crash',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args();assert not a.out.exists()
 roots=[]
 try:
  z=run(a,roots);a.out.write_text(json.dumps(z,indent=2,sort_keys=True)+'\n');print('PASS native groups',z['passed'],'skipped',z['skipped'])
 finally:
  for q in reversed(roots):
   assert q.parent==Path('/tmp')and q.name.startswith('secret-ivy003-durable-')
   if q.is_symlink():q.unlink()
   elif q.is_dir():shutil.rmtree(q)
