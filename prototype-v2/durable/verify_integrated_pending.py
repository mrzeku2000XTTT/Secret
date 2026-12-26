#!/usr/bin/env python3
"""Independent actual integrated v2 send/receive four-boundary crash matrix.
Verify raw SECTRS02/SECDUR02 independently, status read-only and exact intent settle.
Run against shared verified agent-v2 binary when available; never rebuild here.
"""
import argparse,hashlib,json,os,select,signal,stat,subprocess,tempfile,time,shutil
from pathlib import Path
H=Path(__file__).resolve().parent;S=lambda b:hashlib.sha256(b).hexdigest();D=lambda b:hashlib.sha256(b).digest();N=lambda b:int.from_bytes(b,'little');roles=['sender','recipient','worker'];W=bytes([81])*16;T=1700000000

def parse_trust(b):
 assert b[:8]==b'SECTRS02'and b[8]==1 and b[9:25]==W and D(b[:-32])==b[-32:];n=N(b[25:29]);assert n==16;at=29;anchor=b[at:at+n];assert anchor[:8]==b'SECLAB02';at+=n;pins=[b[at+32*i:at+32*(i+1)].hex()for i in range(3)];at+=96;r=b[at];at+=1;pending=None
 if r:
  assert 1<=r<=3;old=b[at:at+32].hex();new=b[at+32:at+64].hex();at+=64;assert pins[r-1]==old and new not in (old,'00'*32);pending={'role':roles[r-1],'old':old,'next':new}
 count=N(b[at:at+4]);at+=4;assert 1<=count<=16;entries=[]
 for _ in range(count):
  z=N(b[at:at+4]);at+=4;assert 0<z<=8192 and at+z+64<=len(b)-32;entries.append({'draftSha':S(b[at:at+z]),'signatureSha':S(b[at+z:at+z+64])});at+=z+64
 assert at==len(b)-32;return {'rawSha':S(b),'anchorTime':N(anchor[8:16]),'pins':dict(zip(roles,pins)),'pending':pending,'signedEntries':entries}

def parse_journal(b,r):
 assert b[:8]==b'SECDUR02' and b[8:12]==b'\1\0\0\0' and b[12:28]==W and b[28:44]==bytes([r])*16 and D(b[:-32])==b[-32:];n=N(b[44:46]);count=N(b[46:48]);assert n==16;anchor=b[48:48+n];assert anchor[:8]==b'SECLAB02';at=48+n;events=[];last=0
 for i in range(count):
  direction=b[at];when=N(b[at+1:at+9]);pin=b[at+9:at+41].hex();z=N(b[at+41:at+45]);at+=45;wire=b[at:at+z];at+=z;assert direction in (1,2) and when>=last and len(wire)==z and wire[:8]==b'SECRETV1' and wire[12:28]==W and z==N(wire[148:152])+232;assert (wire[60:76]==bytes([r])*16) if direction==1 else (wire[76:92]==bytes([r])*16);assert when<N(wire[116:124])<=when+3600;msg=wire[44]-128;events.append({'direction':direction,'at':when,'trustPin':pin,'wireSha':S(wire),'slot':msg});last=when
 assert at==len(b)-32 and len({e['slot']for e in events})==count;return {'rawSha':S(b),'anchorTime':N(anchor[8:16]),'events':events}

def capture(root):
 out={'rawFiles':{p.name:S(p.read_bytes())for p in sorted(root.iterdir())if p.is_file()and not p.is_symlink()}};out['trust']=parse_trust((root/'trust.ledger').read_bytes());out['journals']={r:parse_journal((root/(r+'.ledger')).read_bytes(),i+1)for i,r in enumerate(roles)if (root/(r+'.ledger')).is_file()};return out

def run(binary,expected_sha):
 assert len(expected_sha)==64 and S(binary.read_bytes())==expected_sha and expected_sha!='d19ed9269dbd24eb873d1b431488dedf3a67e3d093643cef0eea9d884c56b6ce'
 results=[];roots=[]
 def net():return {line.split(':',1)[0].strip():[int(v)for v in line.split(':',1)[1].split()]for line in Path('/proc/net/dev').read_text().splitlines()[2:]if ':'in line}
 n0=net();assert set(n0)=={'lo'}and all(v==0 for v in n0['lo']);ns=os.readlink('/proc/self/ns/net')
 def root(name,base=None):
  p=Path(tempfile.mkdtemp(prefix='secret-ivy002-durable-matrix-'+name+'-'));roots.append(p);assert stat.S_IMODE(p.stat().st_mode)==0o700
  if base is not None:
   for f in base.iterdir():
    assert f.is_file()and not f.is_symlink()and stat.S_IMODE(f.stat().st_mode)==0o600;dst=p/f.name;dst.write_bytes(f.read_bytes());dst.chmod(0o600)
  return p
 def cli(root,role,action,slot,now,rc=0,reason=None,mode='lab'):
  args=[str(binary),'--synthetic-local-v2-'+mode,str(root),role,action,str(slot)]
  if mode=='lab':args.append(str(now))
  x=subprocess.run(args,capture_output=True,timeout=60);assert x.returncode==rc,(action,rc,x.returncode,x.stdout,x.stderr)
  if rc:
   err=x.stderr.decode(errors='replace');assert not x.stdout.strip();assert reason is None or reason in err,(reason,err);return {'exit':rc,'stderr':err}
  j=json.loads(x.stdout);assert j['ok']and j['mode']=='synthetic-local-v2-lab'and not j['productionAuthenticated']and not j['networkContacted']and not j['walletUsed']and not j['anchorConfirmed']and not j['fullWorkspaceRollbackProtected'];return j
 def start(root,role,action,now,barrier):
  p=subprocess.Popen([str(binary),'--synthetic-local-v2-lab',str(root),role,action,'1',str(now)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
  ready,_,_=select.select([p.stdout],[],[],30);assert ready,(p.poll(),'barrier timeout');line=p.stdout.readline();assert json.loads(line)['labOnlyCrashBarrier']==barrier,(line,p.stderr.read() if p.poll() is not None else b'');assert p.poll() is None;return p,line.decode().strip()
 def assert_bound(s):assert all(s['trust']['pins'][r]==s['journals'][r]['rawSha'] for r in roles)
 def assert_private(p):
  assert p.stat().st_uid==os.geteuid() and stat.S_IMODE(p.stat().st_mode)==0o700
  for f in p.iterdir():
   q=f.lstat();assert stat.S_ISREG(q.st_mode)and q.st_uid==os.geteuid()and stat.S_IMODE(q.st_mode)==0o600 and q.st_nlink==1
 try:
  send_base=root('send-base');cli(send_base,'admin','trust-init','-',T)
  for i,r in enumerate(roles):cli(send_base,r,'init','-',T+i+1)
  assert_private(send_base);send_original=capture(send_base);assert_bound(send_original);assert all(not j['events']for j in send_original['journals'].values())
  recv_base=root('receive-base',send_base);cli(recv_base,'sender','send',1,T+10);recv_original=capture(recv_base);assert_bound(recv_original);assert len(recv_original['journals']['sender']['events'])==1 and not recv_original['journals']['recipient']['events'];recv_wire=(recv_base/'message-1.bin').read_bytes();
  phases=[('before','hold-before','beforeWorkspaceIntent'),('global','hold-global','afterWorkspaceIntent'),('journal','hold-journal','afterRoleJournal'),('finalized','hold','afterWorkspaceFinalize')]
  for direction,actor,base in [('send','sender',send_base),('receive','recipient',recv_base)]:
   for phase,suffix,expected_barrier in phases:
    print(direction,phase,flush=True);p=root(direction+'-'+phase,base);before=capture(p);assert_bound(before);assert not before['journals'][actor]['events'];now=T+20
    proc,barrier=start(p,actor,direction+'-'+suffix,now,expected_barrier)
    try:
     held=capture(p);busy=cli(p,'admin','status','-',now+1,2,'Storage');assert capture(p)==held and proc.poll() is None
    finally:
     if proc.poll() is None:proc.kill();assert proc.wait(timeout=10)==-signal.SIGKILL
    after=capture(p);assert held==after;pending=after['trust']['pending'];committed=phase in ('journal','finalized')
    if phase=='before':assert after==before and pending is None
    elif phase=='global':assert pending and pending['role']==actor and pending['old']==before['journals'][actor]['rawSha'] and after['journals'][actor]['rawSha']==pending['old']
    elif phase=='journal':assert pending and pending['role']==actor and pending['old']==before['journals'][actor]['rawSha'] and after['journals'][actor]['rawSha']==pending['next']
    else:assert pending is None and after['trust']['pins'][actor]==after['journals'][actor]['rawSha']
    assert len(after['journals'][actor]['events'])==(1 if committed else 0)
    for r in roles:
     if r!=actor:assert after['journals'][r]==before['journals'][r] and after['trust']['pins'][r]==before['trust']['pins'][r]
    if direction=='send':assert not (p/'message-1.bin').exists()
    else:assert (p/'message-1.bin').read_bytes()==recv_wire
    status=cli(p,'admin','status','-',now+1);role_status=cli(p,actor,'status','-',now+1);assert capture(p)==after
    expected_state='pendingOldNoTaskEffect'if phase=='global'else 'pendingNewAlreadyCommitted'if phase=='journal'else 'none';assert status['recovery']==expected_state and role_status['recovery']==expected_state and role_status['authenticatedMessages']==(1 if committed else 0)
    wrongtime=cli(p,'admin','recover','-',T-1,2,'Clock');wrongmode=cli(p,'admin','recover','-',0,2,'Trust',mode='runtime');assert capture(p)==after
    blocked=None;rec=None
    if pending:
     blocked=cli(p,actor,direction,1,now+1,2,'Recovery');assert capture(p)==after
     rec=cli(p,'admin','recover','-',now+1);assert rec['recovery']==('finalizedAlreadyCommittedJournal'if committed else'abortedPendingBeforeJournal')
    settled=capture(p);assert settled['trust']['pending']is None;assert_bound(settled);assert settled['journals']==after['journals'];assert len(settled['journals'][actor]['events'])==(1 if committed else 0)
    retry=cli(p,actor,direction,1,now+2);final=capture(p);assert_bound(final);assert final['trust']['pending']is None and retry['duplicate']==committed and retry['authenticatedMessages']==1;assert len(final['journals'][actor]['events'])==1
    event=final['journals'][actor]['events'][0];relay=(p/'message-1.bin').read_bytes();assert S(relay)==event['wireSha'] and event['slot']==1
    if committed:assert event==after['journals'][actor]['events'][0]
    if direction=='receive':assert relay==recv_wire
    # Fresh exact duplicate retry: no new event, even though clock anchor may advance.
    dup=cli(p,actor,direction,1,now+3);again=capture(p);assert dup['duplicate']and len(again['journals'][actor]['events'])==1 and again['journals'][actor]['events'][0]==event and (p/'message-1.bin').read_bytes()==relay;assert_bound(again);assert_private(p)
    results.append(dict(direction=direction,phase=phase,barrier=barrier,actualSIGKILL=True,before=before,pending=after,status=status,roleStatus=role_status,globalLockRefusal=busy,wrongTimeRefusal=wrongtime,wrongModeRefusal=wrongmode,blockedBeforeRecovery=blocked,recover=rec,settled=settled,retry=retry,final=final,duplicateRetry=dup,finalAfterDuplicate=again,committedWirePreserved=committed,oneLogicalEffect=True))
  assert len(results)==8 and capture(send_base)==send_original and capture(recv_base)==recv_original;assert net()==n0
 finally:
  for p in reversed(roots):
   assert p.parent==Path('/tmp')and p.name.startswith('secret-ivy002-durable-matrix-')and p.is_dir()and not p.is_symlink();shutil.rmtree(p)
 return dict(scope='independent actual integrated native send/receive four-boundary SIGKILL matrix, private lab synthetic only; no whole-root rollback or power-loss guarantee',binarySHA=S(binary.read_bytes()),actualCases=results,passed=8,actualSigkills=8,eachRealGlobalLockRefused=True,pendingStatusReadOnly=True,explicitAdminRecoverOnly=True,wrongTimeAndWrongModeRefusedWithoutWrites=True,positiveRootTouched=False,networkNamespace=ns,networkBefore=n0,networkAfter=n0,productionAuth=False,network=False,wholeRootRollbackProtected=False)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--binary',type=Path,required=True);p.add_argument('--sha',required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args();assert not a.out.exists();x=run(a.binary,a.sha);a.out.write_text(json.dumps(x,indent=2,sort_keys=True)+'\n');print('PASS eight independent integrated native crash matrix cases')
