#!/usr/bin/env python3
"""Independent owner-only process checks. The prior V3 fixture executable and
the aggregate control executable are hash pinned; all roots synthetic and local.
No HTTP or MCP service required to test owner recovery semantics here.
"""
import sys,os,json,tempfile,secrets,stat,hashlib,subprocess,argparse,pathlib,contextlib
D=pathlib.Path(__file__).resolve().parent
sys.dont_write_bytecode=True
sys.path.insert(0,str(D.parent/'process-qa-resume'))
from native_gateway_qa import ScopedFixture,FIX,FIXSHA,ROLES,fresh,dispose,inventory,public,Call,HTTP,READ_TASK,issue_args,assert_isolated
def run(bin,sha,outer):
 assert __debug__ and hashlib.sha256(bin.read_bytes()).hexdigest()==sha
 assert_isolated(outer)
 checks=[]
 def ck(name,ok):assert ok,name;checks.append(name)
 def ctl(op,*args,success=True):
  assert hashlib.sha256(bin.read_bytes()).hexdigest()==sha
  r=subprocess.run([bin,'--synthetic-gateway-v4-'+op,*map(str,args)],capture_output=True,timeout=15,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
  if not success:
   assert r.returncode==2 and r.stdout==b'' and r.stderr in (b'Owner operation refused\n',b'Command refused\n'),op
   return
  assert r.returncode==0 and len(r.stdout)<1024 and r.stderr==b'',op
  j=json.loads(r.stdout);assert j['ok'] is True and j['syntheticOnly'] is True;return j
 with contextlib.ExitStack() as st:
  f=ScopedFixture.__new__(ScopedFixture);f.owned=[];st.callback(f.close)
  f.__init__(outer,mode='runtime',v3_path=FIX,v3_pin=FIXSHA)
  ws,idn=fresh('ledger');st.callback(dispose,ws,idn)
  r=[f.roles[k] for k in ROLES];bi=lambda: {str(i):inventory(p)for i,p in enumerate([ws,*r,f.admin_root])}
  def same_durable(a,b):
   return {k:{p:x for p,x in ds.items()if p!='.'}for k,ds in a.items()}=={k:{p:x for p,x in ds.items()if p!='.'}for k,ds in b.items()}
  ctl('init',ws,r[0],r[0],r[2],success=False);ck('alias before touching uninitialized workspace',not list(ws.iterdir()))
  ctl('status',ws,success=False);ck('status cannot initialize',not list(ws.iterdir()))
  ctl('init',ws,*r);base=bi();ck('host genesis provision registered',ctl('status',ws)['requiredRevision']==1)
  ctl('init',ws,*r);ck('idempotent init same endpoints no file mutation',base==bi())
  ctl('init',ws,r[1],r[0],r[2],success=False);ck('cannot reinterpret mapping',base==bi())
  ctl('status',ws,'extra',success=False);ck('extra arguments rejected without writes',base==bi())
  nonce=f.member('sender').hex();raw=(ws/'gateway.ledger').read_bytes();assert raw.startswith(b'SECGWL04')
  pending=ws/'.secret.pending';fd=os.open(pending,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.write(fd,raw);os.close(fd)
  pending_before=bi();out=ctl('status',ws);ck('status leaves pending physically untouched',out['requiredRevision']==1 and pending_before==bi())
  key=secrets.token_bytes(16)
  ctl('recover',ws,key.hex(),success=False);ck('unknown member cannot recover',pending_before==bi())
  ctl('install',ws,nonce,success=False);ck('ordinary writer refuses pending',pending_before==bi())
  ok=ctl('recover',ws,nonce);ck('explicit scoped recovery removes pending only',ok['recoveredPending'] is True and not pending.exists() and same_durable(base,bi()))
  ok=ctl('recover',ws,nonce);ck('no-op recovery reports no cleanup',ok['recoveredPending'] is False and same_durable(base,bi()))
  a=issue_args(ws,f.member('sender'),public(f.callers['sender']),secrets.token_bytes(16),Call(HTTP,READ_TASK,secrets.token_bytes(16)))
  q=ctl('issue',*a);ck('issued exact synthetic challenge shape',set(q)=={'ok','syntheticOnly','challenge','issued','expiry'} and len(bytes.fromhex(q['challenge']))==32 and q['expiry']>q['issued'])
  t=f.freshness('sender',bytes.fromhex(q['challenge']));ctl('expect',ws,t.hex());b=bi()
  ctl('expect',ws,(t[:-1]+bytes([t[-1]^1])).hex(),success=False);ck('invalid signed observation no effects',b==bi())
  # Unknown/truncated records and header-only fake ledgers cannot be cleaned.
  # These are files in this fresh private fixture, not production recovery.
  private2,wi2=fresh('ledger');st.callback(dispose,private2,wi2);ctl('init',private2,*r)
  legitimate_other=(private2/'gateway.ledger').read_bytes()
  assert legitimate_other[:8]==b'SECGWL04' and legitimate_other[12:44]!=(ws/'gateway.ledger').read_bytes()[12:44]
  for label,raw in [('other-scope-valid-ledger',legitimate_other),('unknown',b'undetermined'),('truncated',b'SECG'),('header-only',b'SECGWL04'+bytes(256)),('floor', (ws/'gateway.floor').read_bytes())]:
   fd=os.open(pending,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.write(fd,raw);os.close(fd);old=bi()
   ctl('recover',ws,nonce,success=False);ck(label+' pending is not discarded',old==bi() and pending.read_bytes()==raw)
   # Fixture isolation only. An application never performs this unlink.
   pending.unlink()
  unresolved=f.roles['worker']/'.secret.pending';fd=os.open(unresolved,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.write(fd,b'uncertain V3 write');os.close(fd)
  check=bi();ctl('issue',*a,success=False);ctl('status',ws);ck('unresolved separate endpoint blocks issue, status still pure',check==bi());unresolved.unlink()
  # Terminal missing floor cannot be recreated by data/status/recovery/init.
  floor=ws/'gateway.floor';assert floor.is_file();floor.unlink();damaged=bi()
  ctl('status',ws,success=False);ctl('recover',ws,nonce,success=False);ctl('init',ws,*r,success=False)
  ck('corrupt activation remains fail-closed without bootstrap reset',damaged==bi())
 return {'caseCount':len(checks),'checks':checks,'fixture':FIXSHA,'control':sha,'regularFilesCompared':'sha256, size, mode','network':False,'syntheticOnly':True}
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--control',type=pathlib.Path,required=True);p.add_argument('--sha',required=True);p.add_argument('--outer',required=True)
 a=p.parse_args();print(json.dumps(run(a.control.resolve(),a.sha,a.outer),indent=2))
