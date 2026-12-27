#!/usr/bin/env python3
"""Real final-binary SIGKILL, bounded event observation on a synthetic root only.
No ptrace, hooks, service patch, raw secret logs, speculative durability claims,
or process signaling beyond the direct child created by this test.
"""
import sys,os,signal,select,fcntl,ctypes,struct,hashlib,subprocess,json,argparse,contextlib,threading,time,secrets
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'process-qa-resume'))
from native_gateway_qa import Gateway,ScopedFixture,ROLES,FIX,FIXSHA,fresh,dispose,assert_isolated,inventory,bounded_read,Call,MCP,HTTP,CREATE_TASK,payload,payload_digest,public,H,pinned_assets
from clients import wire_json,MODERN
# Only the private isolated gateway directory; no recursive or host watcher.
LIBC=ctypes.CDLL(None,use_errno=True)
LIBC.inotify_init1.argtypes=[ctypes.c_int];LIBC.inotify_init1.restype=ctypes.c_int
LIBC.inotify_add_watch.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_uint32];LIBC.inotify_add_watch.restype=ctypes.c_int
IN_MODIFY=2;IN_MOVED_TO=128;IN_CREATE=256
PINS={'control':'76f86a7c3840b98a203462f01bc45aa0f938c00f418b472b235b5173d88a5e8a','http':'c5a52ddcdfa07980a61f66aecf68ca9d3a9b6fd508607220ece5e8b356f2cb09','mcp':'6e8f3976844ec58641d65391a9ca708f973bcd0311d3ab074e6d02ada1df0f65'}
BIN=HERE.parents[1]/'aggregate-v4'
def ledger(raw,mark):
 assert len(raw)>=126 and raw[:12]==b'SECGWL04\x02\x00\x00\x00' and H(mark)==raw[12:44] and H(raw[:-32])==raw[-32:]
 assert len(mark)==156 and H(mark[:-32])==mark[-32:]
 u=lambda n,k:int.from_bytes(raw[n:n+k],'little')
 cn,nt,np,nu,nr=[u(n,2)for n in (44,46,48,50,52)]
 assert 0<cn<=512 and nt<=64 and np<=64 and len(raw)<=524288
 at=94+cn;tasks=[]
 for _ in range(nt):assert at+188<=len(raw)-32;tasks.append(raw[at:at+188]);at+=188
 pending=[]
 for _ in range(np):assert at+185<=len(raw)-32;pending.append(raw[at:at+185]);at+=185
 used=[]
 for _ in range(nu):assert at+32<=len(raw)-32;used.append(raw[at:at+32]);at+=32
 assert len(set(used))==len(used)
 replay={}
 for _ in range(nr):
  a=at;at+=67;assert at<=len(raw)-32;key=(raw[a:a+16],raw[a+16:a+32]);op,code,view=raw[a+64:at]
  assert key not in replay and view in(0,1)
  snapshot=raw[at:at+188]if view else b'';at+=188*view
  replay[key]=(raw[a+32:a+64],op,code,snapshot)
 assert at==len(raw)-32
 return dict(tasks=tasks,pending=pending,used=used,replay=replay,floor=u(54,8))
def view_bytes(t):
 return bytes.fromhex(t['id']+t['issuer']+t['worker'])+bytes([t['status'],t['progress'],t['requestedScopes'],0])+t['version'].to_bytes(8,'little')+bytes.fromhex(t['offerDigest']+t['resultDigest']+t['receiptCommitment']+t['lastPayloadDigest'])
def watch_kill(w,m,c,p,mask,tag):
 proc=m.proc;assert proc.poll() is None and proc.pid>1 and w.ws.parent==Path('/tmp') and w.ws.name.startswith('secret-ivy004-procqa-')
 fd=LIBC.inotify_init1(os.O_CLOEXEC|os.O_NONBLOCK);assert fd>=0
 name=os.fsencode(w.ws);wd=LIBC.inotify_add_watch(fd,name,mask);assert wd>=0
 done=[]
 # Block on actual event; choose no output read until process death.
 def watcher():
  limit=time.monotonic()+6
  while time.monotonic()<limit:
   if not select.select([fd],[],[],max(0,limit-time.monotonic()))[0]:break
   data=os.read(fd,32768);i=0
   while i+16<=len(data):
    n,ev,cookie,z=struct.unpack_from('iIII',data,i);k=data[i+16:i+16+z].split(b'\0',1)[0];i+=16+z
    if n==wd and ev&mask and k==tag:
     try:os.kill(proc.pid,signal.SIGKILL);done.append(True)
     except ProcessLookupError:done.append(False)
     return
 th=threading.Thread(target=watcher,daemon=True);th.start()
 tool,args=c.mcp(p.grant,p.request);m.n+=1;m.calls+=1
 try:
  m.write(wire_json(dict(jsonrpc='2.0',id=m.n,method='tools/call',params=dict(name=tool,arguments=args,_meta=MODERN)))+b'\n')
  th.join(8)
  assert not th.is_alive()
  if not done or not done[0]:return False
  assert proc.wait(timeout=10)==-signal.SIGKILL
  return True
 finally:os.close(fd)
def contention(w,outer):
 # Deterministically hold independent external duplicate process flock.
 cmd="import fcntl,os,sys;f=os.open(sys.argv[1],os.O_RDWR);fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB);print('locked',flush=True);sys.stdin.read()"
 child=subprocess.Popen([sys.executable,'-I','-c',cmd,str(w.ws/'.secret.lock')],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 try:
  assert child.stdout.readline()==b'locked\n'
  before=w.snapshot();q=subprocess.run([w.control,'--synthetic-gateway-v4-status',w.ws],capture_output=True,timeout=5)
  assert q.returncode==2 and not q.stdout and w.snapshot()==before
 finally:
  assert child.poll()is None;child.kill();assert child.wait(timeout=4)==-signal.SIGKILL
 assert w.owner('status',w.ws)['requiredRevision']==1 and w.snapshot()==before
 return True
def scenario(outer,mask,tag):
 with contextlib.ExitStack()as st:
  f=ScopedFixture.__new__(ScopedFixture);f.owned=[];st.callback(f.close);f.__init__(outer,mode='runtime',v3_path=FIX,v3_pin=FIXSHA)
  p,key=fresh('ledger');st.callback(dispose,p,key);assets=pinned_assets()
  args=[]
  for key in ('http','mcp','control'):
   b=BIN/('gateway-'+key+'-final');assert H(b.read_bytes()).hex()==PINS[key];args.extend((b,PINS[key]))
  w=Gateway(f,outer,*args,p,assets);st.callback(w.close_processes)
  c=Call(MCP,CREATE_TASK,secrets.token_bytes(16),f.member('recipient'),payload=payload(1,scopes=3,title='Private synthetic '+secrets.token_hex(6),brief='Synthetic '+secrets.token_hex(10)))
  prep=w.prepare('sender',c);orig=w.snapshot()
  mark=bounded_read(w.ws/'gateway.anchor',156)
  raw=bounded_read(w.ws/'gateway.ledger',524288);old=ledger(raw,mark)
  assert not old['tasks'] and not old['replay'] and len(old['pending'])==1
  assert contention(w,outer)
  m=w.mcp('sender')
  hit=watch_kill(w,m,c,prep,mask,tag)
  if not hit:return {'state':'missed_event'}
  # No attempt to print raw response/keys. Parent waited and kernel reports SIGKILL.
  w.close_processes()
  actual=w.snapshot();assert all(actual[k]==orig[k]for k in ('admin',*ROLES))
  disk=bounded_read(w.ws/'gateway.ledger',524288);observed=ledger(disk,mark);candidate=w.ws/'.secret.pending'
  k=(f.member('sender'),prep.request_id)
  committed=len(observed['tasks'])==1
  if committed:
   assert not candidate.exists()
   assert observed['replay'][k][0:3]==(c.effect(),CREATE_TASK,1)and observed['replay'][k][3]==observed['tasks'][0]
   assert prep.challenge in observed['used']
   assert observed['tasks'][0][:16]==c.task
   state='committed_new'
  else:
   assert disk==raw and not observed['replay']
   if candidate.exists():
    v=bounded_read(candidate,524288)
    try:z=ledger(v,mark)
    except AssertionError:z=None
    if z is None:
     # Partial/unknown pending: exact preservation, explicit denied cleanup.
     s=w.snapshot();q=subprocess.run([w.control,'--synthetic-gateway-v4-recover',w.ws,f.member('sender').hex()],capture_output=True,timeout=5)
     assert q.returncode==2 and not q.stdout and w.snapshot()==s and bounded_read(candidate,524288)==v
     return {'state':'old_with_ambiguous_pending_retained','actualSigkill':True,'exactCommittedLedger':True,'allEndpointRootsUnchanged':True,'cleanupDeniedAndBytesPreserved':True}
    assert len(z['tasks'])==1 and z['tasks'][0][:16]==c.task and z['replay'][k][0:3]==(c.effect(),CREATE_TASK,1)
    check=w.owner('recover',w.ws,f.member('sender').hex());assert check['recoveredPending']is True and not candidate.exists() and bounded_read(w.ws/'gateway.ledger',524288)==raw
    state='old_with_verified_pending'
   else:state='old_without_pending'
  # Fresh authorized replay using exact same logical request and different
  # challenge after process exit and fresh startup. HTTP differs in audience.
  q,retry=w.signed('sender',c.select(HTTP),prep.request_id,duplicate=committed)
  assert retry.challenge!=prep.challenge and q['duplicate'] is committed
  t=q['mutation'];assert t['version']==1 and t['status']==1 and t['id']==c.task.hex() and t['offerDigest']==payload_digest(c.payload).hex()
  q2,_=w.signed('sender',c,prep.request_id,duplicate=True);assert q2['mutation']==t
  assert w.read('sender',c.task,transport=MCP)==t
  end=ledger(bounded_read(w.ws/'gateway.ledger',524288),mark)
  assert end['tasks']==[view_bytes(t)] and end['replay'][k][3]==view_bytes(t) and len(end['replay'])==2
  assert prep.challenge in end['used']and retry.challenge in end['used']
  w.close_processes();assert w.scan_response_privacy()['sensitiveHits']==0
  return {'state':state,'actualSigkill':True,'allEndpointRootsUnchanged':True,'exactSingleLogicalEffectAfterColdRestart':True,'freshCrossTransportRetry':True,'canonicalLedgerChecksumAndPhysicalProjection':True,'separateProcessContentionChecked':True}
def main():
 p=argparse.ArgumentParser();p.add_argument('--outer',required=True);a=p.parse_args();assert __debug__;assert_isolated(a.outer)
 cases=[]
 for mask,tag in ((IN_CREATE,b'.secret.pending'),(IN_MODIFY,b'.secret.pending'),(IN_MOVED_TO,b'gateway.ledger')):
  # Try up to three fresh fixture roots for either event phase; no load/stress.
  for i in range(3):
   r=scenario(a.outer,mask,tag);r['event']={IN_CREATE:'pending-create',IN_MODIFY:'pending-modify',IN_MOVED_TO:'ledger-move-to'}[mask];cases.append(r)
   if ((mask!=IN_MOVED_TO and r['state']=='old_with_verified_pending') or (mask==IN_MOVED_TO and r['state']=='committed_new')) and r.get('actualSigkill'):break
 result={'binaryPins':PINS,'fixture':FIXSHA,'actualRuntimeCases':cases,'method':'bounded localhost fixture inotify + signal on own MCP child; no per-syscall stop or power-loss assertion','production':False}
 print(json.dumps(result,indent=2))
if __name__=='__main__':main()
