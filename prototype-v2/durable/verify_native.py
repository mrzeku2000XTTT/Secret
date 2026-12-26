#!/usr/bin/env python3
"""Synthetic native POSIX bridge and Blood durable journal crash/refusal tests.
Real process kill at explicit barriers (not OS crash/power loss). No keys/peers.
"""
import argparse,errno,hashlib,json,os,select,signal,stat,subprocess,sys,tempfile,shutil,time
from pathlib import Path
H=Path(__file__).resolve().parent;S=lambda b:hashlib.sha256(b).hexdigest();sha=lambda p:S(p.read_bytes())
def run(a,roots):
 results=[];kat=json.loads((H/'KAT-WIRE.json').read_text());wire=bytes.fromhex(kat['wireHex']);assert S(wire)==kat['wireSHA256'];uid=os.geteuid()
 reviewed=H.parents[1]/'pr1-reviewed/review/WIRE-KAT.json';assert sha(reviewed)==kat['sourceBlobSHA256'];orig=json.loads(reviewed.read_text());plain=bytes.fromhex(orig['plaintext']);assert wire==bytes.fromhex(orig['wire'])
 def net():
  return {line.split(':',1)[0].strip():[int(v)for v in line.split(':',1)[1].split()]for line in Path('/proc/net/dev').read_text().splitlines()[2:] if ':' in line}
 n0=net();assert set(n0)=={'lo'} and all(v==0 for v in n0['lo']);namespace=os.readlink('/proc/self/ns/net')
 def own_root(label):
  p=Path(tempfile.mkdtemp(prefix='secret-ivy002-durable-'+label+'-'));os.chmod(p,0o700);roots.append(p);assert p.stat().st_uid==uid and stat.S_IMODE(p.stat().st_mode)==0o700;return p
 def inv(p):
  out={}
  for q in sorted(p.iterdir()):
   s=q.lstat();d={'mode':oct(stat.S_IMODE(s.st_mode)),'uid':s.st_uid,'nlink':s.st_nlink}
   if q.is_symlink():d['symlink']=os.readlink(q)
   elif q.is_file():d['sha256']=sha(q);d['bytes']=s.st_size
   elif q.is_dir():d['dir']=True
   out[q.name]=d
  return out
 def pins(p):return S(json.dumps(inv(p),sort_keys=True,separators=(',',':')).encode())
 def probe(p,cmd,rc=0,expected=None):
  x=subprocess.run([str(a.probe),str(p),cmd],capture_output=True,timeout=30);err=x.stderr.decode();assert x.returncode==rc,(cmd,rc,x.returncode,err,x.stdout)
  if expected is not None:assert expected in err,(cmd,expected,err)
  return err.strip()
 def regular(p):
  assert p.stat().st_uid==uid and stat.S_IMODE(p.stat().st_mode)==0o700
  for q in p.iterdir():
   t=q.lstat();assert stat.S_ISREG(t.st_mode) and t.st_uid==uid and stat.S_IMODE(t.st_mode)==0o600 and t.st_nlink==1
 def wait_line(proc,stream,needle):
  limit=time.monotonic()+20
  while time.monotonic()<limit:
   fd=stream.fileno();ready,_,_=select.select([fd],[],[],max(0,limit-time.monotonic()))
   if not ready:break
   line=stream.readline()
   if not line:break
   if needle in line:return line.rstrip().decode()
  raise AssertionError(('barrier missing',proc.poll(),needle))
 def kill(proc):
  assert proc.poll() is None;proc.kill();rc=proc.wait(timeout=10);assert rc==-signal.SIGKILL;return rc
 def record(name,**kw):results.append(dict(case=name,**kw))
 sample=own_root('sample');probe(sample,'init',expected='INIT');old=(sample/'agent.ledger').read_bytes();probe(sample,'send',expected='duplicate=false');new=(sample/'agent.ledger').read_bytes();assert old!=new and (sample/'relay.bin').read_bytes()==wire and wire in new and plain not in old and plain not in new and plain not in wire;regular(sample)
 # Exact known valid synthetic encrypted journal image as physical fixture.
 f0=sample/'old.fixture';f1=sample/'new.fixture';f0.write_bytes(old);f1.write_bytes(new);os.chmod(f0,0o600);os.chmod(f1,0o600)
 record('native synthetic exact journal bytes',oldSHA=S(old),newSHA=S(new),wireSHA=S(wire),rootOwner=uid,rootMode='0700',fileMode='0600',allRegularSingleLink=True,knownSyntheticPlaintextAbsent=True)
 # Actual native Blood hold after commit before relay export, real SIGKILL,
 # independent fresh process returns same already durable ciphertext.
 p=own_root('ledger-gap');probe(p,'init');proc=subprocess.Popen([str(a.probe),str(p),'hold'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 line=wait_line(proc,proc.stderr,b'BARRIER AFTER_LEDGER_BEFORE_RELAY');assert (p/'agent.ledger').read_bytes()==new and not (p/'relay.bin').exists();before=pins(p);assert probe(p,'status',2,'OPEN_Busy')=='OPEN_Busy';assert pins(p)==before
 rc=kill(proc);assert (p/'agent.ledger').read_bytes()==new and not (p/'relay.bin').exists();assert probe(p,'status',expected='STATUS 1')=='STATUS 1'
 assert probe(p,'send',expected='duplicate=true')=='SEND duplicate=true';assert (p/'agent.ledger').read_bytes()==new and (p/'relay.bin').read_bytes()==wire
 final=pins(p);probe(p,'send',expected='duplicate=true');assert pins(p)==final;regular(p)
 record('native Blood process kill between durable ledger and relay publication',barrier=line,killExit=rc,competitorRefused='OPEN_Busy',freshStatus='STATUS 1',duplicate=True,wireSHA=S(wire),ledgerSHA=S(new),exactRetryNoMutation=True,priorNoRelay=True)
 # Test-only hooks are only four explicit stop points, same exact bridge.
 for step in (1,2,3,4):
  p=own_root(f'stage-{step}');probe(p,'init');assert (p/'agent.ledger').read_bytes()==old
  proc=subprocess.Popen([str(a.crash),str(p),str(f0),str(f1),str(step)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
  line=wait_line(proc,proc.stdout,f'BARRIER {step}'.encode());rc=kill(proc);expected=old if step==1 else new;assert (p/'agent.ledger').read_bytes()==expected
  pending=(p/'.secret.pending').exists();assert pending==(step==1);before=S(expected);status=probe(p,'status',expected='STATUS 0' if step==1 else 'STATUS 1');assert not (p/'.secret.pending').exists() and (p/'agent.ledger').read_bytes()==expected
  # After a pre-rename abandoned stage, exact fresh send commits once.
  if step==1:probe(p,'send',expected='duplicate=false')
  else:probe(p,'send',expected='duplicate=true')
  assert (p/'agent.ledger').read_bytes()==new and (p/'relay.bin').read_bytes()==wire;regular(p)
  record('POSIX stable boundary '+str(step),stage=['','temp fsync before rename','rename completed before directory fsync','directory fsync before readback','exact readback before caller ack'][step],barrier=line,killExit=rc,visibleAfterKill='prior'if step==1 else'next',abandonedTemp=pending,freshStatus=status,priorOrNextSHA=before,finalJournalSHA=S(new),finalRelaySHA=S(wire))
 # Wrong valid expected generation while current valid journal differs.
 p=own_root('stale');probe(p,'init');probe(p,'send');before=pins(p);x=subprocess.run([str(a.crash),str(p),str(f0),str(f1),'0'],capture_output=True,timeout=30);assert x.returncode==2 and x.stdout.strip()==b'REPLACE -6' and pins(p)==before;record('exact CAS stale previous generation',result='-6 Stale',unchanged=True)
 p=own_root('missing');probe(p,'init');(p/'agent.ledger').unlink();before=pins(p);probe(p,'status',2,'READ_Missing');x=subprocess.run([str(a.crash),str(p),str(f0),str(f1),'0'],capture_output=True,timeout=30);assert x.returncode==2 and x.stdout.strip()==b'REPLACE -4' and pins(p)==before;record('missing expected journal not silently seeded',result='-4 Missing',unchanged=True)
 # Immutable relay conflict must not overwrite; original ledger preserved.
 p=own_root('relay-conflict');probe(p,'init');probe(p,'send');c=p/'relay.bin';changed=bytearray(wire);changed[-1]^=1;c.write_bytes(changed);before=pins(p);probe(p,'send',2,'PUBLISH_Existing');assert pins(p)==before and c.read_bytes()==changed;record('immutable relay disagreement',result='Existing',unchanged=True)
 # Private mode, no-follow and hardlinks. Only disposable test roots touched.
 p=own_root('mode');p.chmod(0o755);probe(p,'init',2,'OPEN_Permission');assert not list(p.iterdir());p.chmod(0o700);record('nonprivate root mode refused',actualMode='0755',result='Permission',noFiles=True)
 p=own_root('symlink-root');p.rmdir();p.symlink_to(sample,target_is_directory=True);before=pins(sample);probe(p,'init',2,'OPEN_Permission');assert pins(sample)==before;p.unlink();roots.remove(p);record('symlink root refused',targetUnchanged=True)
 for kind in ('mode','hardlink','symlink'):
  p=own_root('file-'+kind);probe(p,'init');ledger=p/'agent.ledger';target=sample/'old.fixture';before_target=sha(target)
  if kind=='mode':ledger.chmod(0o644)
  elif kind=='hardlink':os.link(ledger,p/'other.bin')
  else:ledger.unlink();ledger.symlink_to(target)
  before=pins(p);probe(p,'status',2,'READ_Corrupt');assert pins(p)==before and sha(target)==before_target;record('ledger '+kind+' refused',result='Corrupt',unchanged=True,targetUnchanged=True)
 for kind in ('lock','pending'):
  p=own_root('internal-'+kind);probe(p,'init');q=p/('.secret.'+kind);target=sample/'old.fixture'
  if q.exists():q.unlink()
  q.symlink_to(target);before=pins(p);before_target=sha(target);probe(p,'status',2,'OPEN_Permission' if kind=='lock' else 'OPEN_Corrupt');assert pins(p)==before and sha(target)==before_target;record('internal '+kind+' symlink refused',unchanged=True,targetUnchanged=True)
 # Deterministic root path switch between temp fsync and rename. All paths
 # are our private synthetic roots; no broad hostile same-UID claims.
 p=own_root('path-switch');probe(p,'init');proc=subprocess.Popen([str(a.crash),str(p),str(f0),str(f1),'1'],stdout=subprocess.PIPE,stderr=subprocess.PIPE);wait_line(proc,proc.stdout,b'BARRIER 1')
 backup=own_root('path-backup');backup.rmdir();p.rename(backup);p.mkdir(mode=0o700);os.kill(proc.pid,signal.SIGCONT);out,err=proc.communicate(timeout=20);assert proc.returncode==2 and b'REPLACE -2' in out and (backup/'agent.ledger').read_bytes()==old and not list(p.iterdir());record('directory path substitution after fsync refused by anchored inode',result='-2 Permission',oldLedgerUnchanged=True,replacementEmpty=True)
 # Actual owner/mode validation is exercised on all successful roots/files.
 # Attempt a different-UID empty *own disposable* directory only; no elevation.
 p=own_root('ownership');owner_case='unavailable: process lacks permission to set other UID'
 try:os.chown(p,65534,-1)
 except OSError as e:
  assert e.errno in (errno.EPERM,errno.EACCES,errno.EINVAL);owner_case=f'unavailable: different UID not assignable in isolated namespace (errno {e.errno})'
 else:
  assert p.lstat().st_uid!=uid;probe(p,'init',2,'OPEN_Permission');owner_case='actual wrong UID directory refused';p.rmdir();roots.remove(p)
 record('different UID refusal capability',actualOwnerValidationUID=uid,wrongOwnerTest=owner_case)
 n1=net();assert n1==n0;skipped=1 if owner_case.startswith('unavailable')else 0
 return dict(scope='actual Blood native synthetic encrypted journal, POSIX single-writer and explicit test-only process kill boundaries; no power-loss/hostile-same-UID/production security claim',binarySHA=sha(a.probe),testOnlyCrashBinarySHA=sha(a.crash),sourceWireSHA=S(wire),observedPriorSHA=S(old),observedNextSHA=S(new),results=results,observedGroups=len(results),passedNativeGroups=len(results)-skipped,skippedForeignUidGroups=skipped,nativeCryptoAuthenticationClaim=False,network=False,networkNamespace=namespace,networkBefore=n0,networkAfter=n1,productionKeys=False,concurrencyGuarantee='single writer for cooperative participants; lock held through all operations; same UID attacker outside model',wrongOwnerTest=owner_case)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--probe',type=Path,required=True);p.add_argument('--crash',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args();assert not a.out.exists()
 # All roots are allocated by own_root and guarded; cleanup after result uses
 # tracked output paths only, and not any prior/source/user directory.
 roots=[]
 try:
  x=run(a,roots);a.out.write_text(json.dumps(x,indent=2,sort_keys=True)+'\n');print('PASS',x['passedNativeGroups'],'native groups; skipped actual foreign-UID test:',x['skippedForeignUidGroups'])
 finally:
  for q in reversed(roots):
   assert q.parent==Path('/tmp') and q.name.startswith('secret-ivy002-durable-')
   if q.is_symlink():q.unlink()
   elif q.is_dir():shutil.rmtree(q)
