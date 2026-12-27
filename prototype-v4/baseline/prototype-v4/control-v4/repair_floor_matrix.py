#!/usr/bin/env python3
"""Focused test: explicit cleanup while workspace learns newer signed lineage.
No projected transactions, HTTP, provider, or arbitrary imported member state."""
import sys,os,json,pathlib,hashlib,secrets,argparse,subprocess,contextlib
sys.dont_write_bytecode=True
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent.parent/'process-qa-resume'))
from native_gateway_qa import ScopedFixture,ROLES,FIX,FIXSHA,fresh,dispose,assert_isolated,inventory
def main():
 p=argparse.ArgumentParser();p.add_argument('--binary',required=True,type=pathlib.Path);p.add_argument('--sha',required=True);p.add_argument('--outer',required=True)
 a=p.parse_args();assert_isolated(a.outer)
 b=a.binary.resolve();assert hashlib.sha256(b.read_bytes()).hexdigest()==a.sha
 names=[]
 def check(s,cond):assert cond,s;names.append(s)
 def call(op,*args,ok=True):
  r=subprocess.run([b,'--synthetic-gateway-v4-'+op,*map(str,args)],capture_output=True,timeout=15,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
  if not ok:assert not r.stdout and r.returncode==2 and r.stderr==b'Owner operation refused\n';return
  assert r.returncode==0 and not r.stderr;j=json.loads(r.stdout);assert j['ok']and j['syntheticOnly'];return j
 with contextlib.ExitStack()as st:
  f=ScopedFixture.__new__(ScopedFixture);f.owned=[];st.callback(f.close);f.__init__(a.outer,mode='runtime',v3_path=FIX,v3_pin=FIXSHA)
  ws,wi=fresh('ledger');st.callback(dispose,ws,wi);call('init',ws,*[f.roles[k]for k in ROLES])
  before_floor=(ws/'gateway.floor').read_bytes()
  sender,worker=map(lambda r:f.member(r).hex(),('sender','worker'))
  assert f.revoke('worker')==2
  from native_gateway_qa import public,Call,HTTP,READ_TASK,issue_args
  q=call('issue',*issue_args(ws,f.member('sender'),public(f.callers['sender']),secrets.token_bytes(16),Call(HTTP,READ_TASK,secrets.token_bytes(16))))
  signed=f.freshness('sender',bytes.fromhex(q['challenge']),revision=2);call('expect',ws,signed.hex());s=call('status',ws)
  prospective=(ws/'gateway.floor').read_bytes();assert signed in prospective and signed not in before_floor
  check('new signed floor before missing member history',s['requiredRevision']==2 and s['installedRevision']==1)
  # Simulate exactly the temp+prior pair for the genuine newly-signed floor
  # publication above. This is controlled crash-state injection, not SIGKILL.
  pending=ws/'.secret.pending';(ws/'gateway.floor').write_bytes(before_floor)
  fd=os.open(pending,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.write(fd,prospective);os.close(fd);frozen=inventory(ws)
  call('recover',ws,sender,ok=False);check('real newer signed floor preimage preserved while committed floor is still older',frozen==inventory(ws) and signed in pending.read_bytes())
  # Fixture reset only, retaining exactly the same signed observation;
  # this deliberately does not claim application auto-recovery.
  pending.unlink();(ws/'gateway.floor').write_bytes(prospective)
  v=inventory(ws);call('install',ws,sender,ok=False);check('install refuses history below signed floor without writes',v==inventory(ws))
  f.endpoint('worker','challenge-send','4');f.admin_issue('worker');f.endpoint('worker','expect');f.endpoint('worker','install');f.refresh()
  assert f.ep['worker']['installedRevision']==2
  call('install',ws,worker)
  pending=ws/'.secret.pending';fd=os.open(pending,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.write(fd,(ws/'gateway.ledger').read_bytes());os.close(fd);snap=inventory(ws)
  call('recover',ws,sender,ok=False);check('stale but active member cannot clean pending',snap==inventory(ws))
  call('recover',ws,worker,ok=False);check('revoked member with matching signed revision cannot clean pending',snap==inventory(ws))
  f.learn('sender',install=True)
  check('independent member update did not alter pending workspace',snap==inventory(ws))
  q=call('recover',ws,sender)
  check('current unrevoked member with authenticated exact lineage can explicitly clean',q['recoveredPending']and not pending.exists())
  call('install',ws,sender);s=call('status',ws);check('known floor and member history agree after repair',s['requiredRevision']==s['installedRevision']==2)
 print(json.dumps({'checks':names,'count':len(names),'control':a.sha,'fixture':FIXSHA,'scope':'owner-only recovery/synthetic-only'},indent=2))
if __name__=='__main__':main()
