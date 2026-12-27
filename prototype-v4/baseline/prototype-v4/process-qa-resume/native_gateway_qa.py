#!/usr/bin/env python3
"""Synthetic owner plus normal localhost HTTP/stdio interoperability. No mocks.
Binary pins are required; service processes run only in a new loopback namespace.
Do not run Python with -O (assertions form checks). All keys ephemeral test fixtures.
"""
import argparse,base64,contextlib,hashlib,json,os,secrets,shutil,stat,subprocess,sys,tempfile
from pathlib import Path
sys.dont_write_bytecode=True
HOME=Path(__file__).resolve().parent
V4=HOME.parent
sys.path[:0]=[str(V4/'process-qa-v4'),str(V4/'review-v4')]
from environment import NativeEnvironment
from clients import Call,HTTP,MCP,CREATE_TASK,READ_TASK,TRANSITION,READ_RECEIPT,LIST_TASKS,Z16,Z32,json_strict,assert_isolated
from authority_oracle import payload,payload_digest,H,public,public_kat,LIST_AGENTS
from v3_fixture import Fixture,ROLES,bounded_read
from local_clients import inventory
MAIN='c912cdf5cba37bb68d40e61d6af612155df3f1f2'
PR3='a72c243219fbddede6821f17906a72f6a857fb2d'
FIXSHA='86e24ca2dcb55485bb5f3480cee07b7d42992e91d7260d1a22abdb942fa02eae'
FIX=V4.parents[0]/'aggregate-v4/endpoint-v4-fixture-native'
STATUS={'project':'Secret','protocolCore':'Blood','mode':'local-gateway-synthetic','taskGatewayConfigured':True,'messageDelivery':False,'authenticatedAgents':False,'kaspaAnchor':'unconfirmed','settlementEnabled':False}
def fresh(tag):
 assert tag in (*ROLES,'admin','ledger','assets')
 p=Path(tempfile.mkdtemp(prefix='secret-ivy004-procqa-'+tag+'-',dir='/tmp'))
 s=p.lstat();assert p.parent==Path('/tmp') and stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700
 return p,(s.st_dev,s.st_ino)
def dispose(p,identity):
 s=p.lstat()
 assert p.parent==Path('/tmp') and p.name.startswith('secret-ivy004-procqa-') and stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and (s.st_dev,s.st_ino)==identity
 shutil.rmtree(p)
class ScopedFixture(Fixture):
 def _root(self,role):
  p,key=fresh(role);self.owned.append((p,key));return p
 def close(self):
  for p,i in reversed(self.owned):dispose(p,i)
  self.owned=[];self.ep={};self.prov={};self.a={};self.callers={};self.logs=[]
def issue_args(ws,member,caller,rid,c):
 assert len(member)==len(rid)==16 and len(caller)==32
 c.canonical()
 return [ws,member.hex(),caller.hex(),rid.hex(),str(c.audience),str(c.operation),c.task.hex(),c.peer.hex(),c.receipt.hex(),str(c.cursor),str(c.page),str(c.version),c.payload.hex() or '-']
class Gateway(NativeEnvironment):
 def __init__(self,fixture,outer,http,hpin,mcp,mpin,control,cpin,ws,assets):
  super().__init__(fixture,outer,http,hpin,mcp,mpin)
  self.observed=[];self.mutations={};self.plaintext=[];self.physical=[]
  self.control=self.checked(control,cpin);self.cpin=cpin;self.ws=ws;self.assets=assets
  self.owner('init',ws,*[self.fixture.roles[r]for r in ROLES])
 def owner(self,action,*argv):
  assert self.checked(self.control,self.cpin)==self.control
  assert action in ('init','expect','install','recover','status','issue')
  self.control_calls+=1
  t=subprocess.run([str(self.control),'--synthetic-gateway-v4-'+action,*map(str,argv)],capture_output=True,timeout=10,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
  # No raw credentials, arguments, state, stdout or stderr written into receipts.
  assert len(t.stdout)+len(t.stderr)<16384 and t.returncode==0,'native owner control refused '+action
  j=json_strict(t.stdout);assert j.get('ok') is True and not t.stderr,'owner response does not match contract '+action
  return j
 def root_paths(self):return {'ledger':self.ws,'admin':self.fixture.admin_root,**self.fixture.roles}
 def http_args(self,r):return ['--local-gateway',self.assets,self.ws]
 def mcp_args(self,r):return ['--local-gateway',self.ws]
 def issue_challenge(self,r,c,request_id,caller_pk):
  j=self.owner('issue',*issue_args(self.ws,self.member(r),caller_pk,request_id,c))
  assert type(j['issued'])is int and type(j['expiry'])is int and len(j['challenge'])==64 and j['challenge']==j['challenge'].lower() and j['syntheticOnly']is True
  return {'value':bytes.fromhex(j['challenge']),'issued':j['issued'],'expiry':j['expiry']}
 def install_freshness(self,r,wire):
  self.owner('expect',self.ws,wire.hex())
 def status(self):
  before=self.snapshot()
  j=[self.read_body(self.http_status('sender')),self.read_body(self.mcp_status('sender',True)),self.read_body(self.mcp_status('sender',False))]
  assert j==[STATUS]*3 and self.snapshot()==before
 def deliver(self,r,c,p):
  return self.http(r).call(c,p.grant,p.request)if c.audience==HTTP else self.mcp(r).call(c,p.grant,p.request)
 def signed(self,r,c,rid=None,duplicate=False):
  p=self.prepare(r,c,rid)
  q=self.success(self.deliver(r,c,p))
  assert q['duplicate'] is duplicate and q['syntheticOnly'] is True and q['anchorConfirmed'] is False
  self.observed.append((self.member(r),p.request_id,c.effect(),c.operation,duplicate,p.challenge))
  if q['mutation'] is not None and not duplicate:self.mutations[(self.member(r),p.request_id)]=q['mutation']
  return q,p
 def inventory_ledger(self,task):
  marker=bounded_read(self.ws/'gateway.anchor',156);blob=bounded_read(self.ws/'gateway.ledger',524288)
  assert len(marker)==156 and marker[:12]==b'SECGMA04\x02\x00\x00\x00' and H(marker[:-32])==marker[-32:]
  assert blob[:12]==b'SECGWL04\x02\x00\x00\x00' and H(marker)==blob[12:44] and H(blob[:-32])==blob[-32:]
  u=lambda n,k:int.from_bytes(blob[n:n+k],'little');clock,nt,np,nu,nr=[u(n,2)for n in (44,46,48,50,52)]
  assert nt==1 and 0<clock<=512;at=94+clock
  def bytes_for(t):
   return bytes.fromhex(t['id']+t['issuer']+t['worker'])+bytes([t['status'],t['progress'],t['requestedScopes'],0])+t['version'].to_bytes(8,'little')+bytes.fromhex(t['offerDigest']+t['resultDigest']+t['receiptCommitment']+t['lastPayloadDigest'])
  assert blob[at:at+188]==bytes_for(task);at+=188+185*np
  retired={blob[i:i+32]for i in range(at,at+32*nu,32)};at+=32*nu;assert len(retired)==nu
  replay={}
  for _ in range(nr):
   a=at;at+=67;key=(blob[a:a+16],blob[a+16:a+32]);op,code,has=blob[a+64:a+67];assert key not in replay and has in(0,1)
   view=blob[at:at+188]if has else b'';at+=188*has;replay[key]=(blob[a+32:a+64],op,code,view)
  assert at==len(blob)-32 and set(replay)=={(m,rid)for m,rid,e,op,dup,ch in self.observed}
  for m,rid,e,op,dup,ch in self.observed:
   actual=bytes_for(self.mutations[m,rid]) if(m,rid)in self.mutations else b''
   assert ch in retired and replay[m,rid]==(e,op,1 if actual else 0,actual)
  assert all(value not in blob and value.hex().encode()not in blob for value in self.fixture.private_markers()+self.plaintext if len(value)>=16)
  self.physical.append({'tasks':nt,'logicalRequestRows':nr,'retiredChallenges':nu,'pending':np,'observedNativeSuccesses':len(self.observed),'mutationSnapshots':len(self.mutations),'taskVersion':task['version'],'publicProjectionMatchesLedger':True})
 def read(self,r,task,transport=MCP):
  q,_=self.signed(r,Call(transport,READ_TASK,task));assert len(q['tasks'])==1;return q['tasks'][0]
 def discover(self):
  expected={'secret.status','secret.list_tasks','secret.read_task','secret.list_agents','secret.read_receipt','secret.create_task','secret.transition_task','secret.accept_task','secret.submit_result'}
  snapshot=self.snapshot()
  m=self.mcp('sender')
  for modern in (False,True):
   r=m.request('tools/list',modern=modern);actual=r['result']['tools']
   assert len(actual)==len(expected) and {x['name'] for x in actual}==expected and all(x['inputSchema']['additionalProperties'] is False for x in actual)
  assert self.snapshot()==snapshot
 def lists(self,last,labels,check_nonparticipant=True):
  roster=[dict(id=k.hex(),generation=v[1],revoked=v[3])for k,v in self.fixture.a['history'][-1]['members'].items()]
  p1,_=self.signed('sender',Call(HTTP,LIST_AGENTS,cursor=0,page=1))
  assert p1['agents']==roster[:1] and p1['nextCursor']==1
  p2,_=self.signed('sender',Call(MCP,LIST_AGENTS,cursor=1,page=2));assert p2['agents']==roster[1:] and p2['nextCursor'] is None
  view,_=self.signed('sender',Call(MCP,LIST_TASKS,page=1));assert view['tasks']==[last] and view['nextCursor'] is None
  if check_nonparticipant:
   other,_=self.signed('worker',Call(HTTP,LIST_TASKS,page=64));assert other['tasks']==[] and other['nextCursor'] is None
  labels.append('authenticated_roster_pages_and_participant_filtered_tasks_rev'+str(len(self.fixture.a['history'])))
 def members(self):
  return self.member('sender'),self.member('recipient')
 def new_task(self,task):
  a,b=self.members();desc='Test-only task '+secrets.token_hex(7);brief='Synthetic fixture '+secrets.token_hex(9)
  body=payload(1,scopes=3,title=desc,brief=brief);self.private_tokens += [desc.encode(),brief.encode(),body];self.plaintext += [desc.encode(),brief.encode(),body]
  c=Call(HTTP,CREATE_TASK,task,b,payload=body);q,r=self.signed('sender',c)
  assert self.is_task(q['mutation'],task,a,b,status=1,version=1,progress=0,offer=payload_digest(body))
  return c,r,q['mutation']
 def lifecycle(self,labels):
  self.status();labels.append('read_only_status_same_in_three_native_protocol_modes');self.discover();labels.append('legacy_and_modern_mcp_discover_exact_local_tools')
  h=self.http('sender')
  for n,pin in ASSETS.items():
   uri='/' if n=='index.html'else '/'+n
   code,_,data=h.raw(h.make('GET',uri))
   assert code==200 and H(data).hex()==pin
  labels.append('real_http_four_original_static_assets_byte_exact')
  task=os.urandom(16);a,b=self.members()
  c,p,o=self.new_task(task);labels.append('http_signed_offer_v1')
  m=c.select(MCP);rep,r=self.signed('sender',m,p.request_id,duplicate=True)
  assert rep['mutation']==o and m.effect()==c.effect() and p.challenge!=r.challenge and p.request!=r.request
  labels.append('fresh_signed_mcp_retry_same_logical_offer')
  digest=payload_digest(c.payload);result=H(os.urandom(32));notice=H(os.urandom(32))
  last=o
  for au,role,peer,wantver,wantstate,wantpct,typed in (
      (MCP,'recipient',a,2,2,0,payload(2,offer=digest)),
      (HTTP,'recipient',a,3,2,40,payload(4,offer=digest,progress=40,note='synthetic fixture')),
      (MCP,'recipient',a,4,4,100,payload(5,offer=digest,result=result,summary='synthetic fixture')),
      (HTTP,'sender',b,5,5,100,payload(6,result=result,receipt=notice))):
   q,_=self.signed(role,Call(au,TRANSITION,task,peer,version=wantver-1,payload=typed));last=q['mutation']
   assert self.is_task(last,task,a,b,status=wantstate,version=wantver,progress=wantpct,offer=digest)
   labels.append('actual_transport_task_version_'+str(wantver))
  q,_=self.signed('recipient',Call(MCP,READ_RECEIPT,task,receipt=notice));assert q['receipt']==last and last['resultDigest']==result.hex() and last['receiptCommitment']==notice.hex() and q['verifiedSignature'] is False and q['anchorConfirmed'] is False
  labels.append('participant_reads_receipt_notice_only');self.lists(last,labels)
  self.close_processes()
  assert self.read('sender',task)==last
  labels.append('cold_process_recovers_completed_receipted_task')
  self.status()
  return task,last
 def registry_status(self):
  before=self.snapshot();r=self.owner('status',self.ws)
  assert type(r['installedRevision'])is int and type(r['requiredRevision'])is int and before==self.snapshot()
  return r['installedRevision'],r['requiredRevision']
 def observe(self,r,revision):
  # Owner receives a genuine signed notice first. Observation is not installation
  # or a task request. It may advance global requirements without an effect.
  raw=self.fixture.freshness(r,os.urandom(32),revision=revision)
  self.private_tokens.append(raw);self.install_freshness(r,raw)
 def install(self,r):
  self.fixture.learn(r,install=True)
  self.owner('install',self.ws,self.member(r).hex())
 def revocation(self,task,known,labels):
  f=self.fixture
  assert self.registry_status()==(1,1)
  old=Call(HTTP,READ_TASK,task);oldauth=self.prepare('sender',old)
  assert f.revoke('worker')==2
  self.observe('sender',2);assert self.registry_status()==(1,2)
  # A normal read by the still-active member must wait for installed rev2;
  # successful authorization in old state is not a second authority path.
  assert self.denied(self.deliver('sender',old,oldauth))
  labels.append('owner_genuine_signed_observation_blocks_current_read_until_history_installed')
  self.install('sender');assert self.registry_status()==(2,2)
  self.close_processes();assert self.read('sender',task)==known
  self.lists(known,labels,False);self.inventory_ledger(known);labels.append('active_member_recovers_same_task_after_required_revocation_history')
 def observed_peer_floor(self,labels):
  # Ordinary operation race, not a forged input: a genuine admin issued a
  # newer registry revision to B, while A's old task offer is queued.
  f=self.fixture;task=os.urandom(16);a,b=self.members()
  typed=payload(1,scopes=3,title='Peer availability fixture',brief='Synthetic owned role discovery')
  op=Call(HTTP,CREATE_TASK,task,b,payload=typed);old=self.prepare('sender',op)
  assert f.revoke('worker')==2
  f.endpoint('recipient','challenge-receive','1');f.admin_issue('recipient');f.endpoint('recipient','expect');f.refresh()
  assert f.ep['recipient']['requiredRevision']==2 and f.ep['sender']['installedRevision']==1
  # No call to V4 expect/install after B learns the floor.
  ledger=bounded_read(self.ws/'gateway.ledger',524288);prior=self.snapshot()
  self.status();assert self.snapshot()==prior
  assert self.denied(self.deliver('sender',op,old))
  assert ledger==bounded_read(self.ws/'gateway.ledger',524288)
  assert self.registry_status()==(1,2)
  labels.append('b_independently_learns_new_signed_history_a_old_offer_refused_no_task_bytes_changed')
  self.install('sender');assert self.registry_status()==(2,2)
  # Mark only the separately provisioned B profile temporarily offline.
  # Restore that same owned file in finally; no arbitrary paths or mutations.
  fresh=self.prepare('sender',op);src=f.roles['recipient']/'endpoint.state';off=f.roles['recipient']/'endpoint.state.offline-qa'
  assert not off.exists() and src.is_file()and not src.is_symlink()
  ledger=bounded_read(self.ws/'gateway.ledger',524288);src.rename(off)
  try:
   prior=self.snapshot();self.status();assert self.snapshot()==prior
   assert self.denied(self.deliver('sender',op,fresh));assert ledger==bounded_read(self.ws/'gateway.ledger',524288)
  finally:off.rename(src)
  labels.append('one_provisioned_peer_unavailable_stops_new_offer_readonly_status_unchanged')
  # Same genuine A signature on the same unconsumed fresh challenge, but
  # only after B availability returns. A recovered and installed rev2.
  q=self.success(self.deliver('sender',op,fresh))
  assert not q['duplicate'] and self.is_task(q['mutation'],task,a,b,status=1,version=1,progress=0,offer=payload_digest(typed))
  self.observed.append((self.member('sender'),fresh.request_id,op.effect(),op.operation,False,fresh.challenge))
  self.mutations[self.member('sender'),fresh.request_id]=q['mutation']
  self.close_processes();assert self.read('sender',task)==q['mutation'];self.inventory_ledger(q['mutation'])
  labels.append('matching_history_and_restored_peer_admit_once_recovered_exact_ledger')
 def rotation(self,labels):
  f=self.fixture;task=os.urandom(16);c,p,old=self.new_task(task)
  assert len(f.prov['sender']['public'])==1
  assert f.rotate('sender')==2 and len(f.prov['sender']['public'])==2
  self.observe('sender',2);self.install('sender');assert self.registry_status()==(2,2)
  q,ret=self.signed('sender',c.select(MCP),p.request_id,duplicate=True)
  assert ret.grant!=p.grant and ret.challenge!=p.challenge and q['mutation']==old
  self.close_processes();assert self.read('sender',task)==old
  self.inventory_ledger(old);labels.append('same_member_rekey_fresh_mcp_retry_and_cold_read_retains_original_v1')
ASSETS={'index.html':'6bfb205fe37cf999996e83e234eeac716f2835e7ab4350e7667833e597bbafb6','styles.css':'d01a7946559476ed28d59f4a9ec2145497e9bf7aea56a53f84cd5dfb452f0876','app.js':'b9f7f2411b3a756b49b6ebf240cf3328e52ff0403d12ba72de5a101af4d4cdff','assets/secret-logo.png':'b17dd905477f08c9fadc8c70828ea24c7da580fc9ec6c9c92cb847f1c3708140'}
def pinned_assets():
 root=V4.parents[0]/'aggregate-v4/ui'
 for n,pin in ASSETS.items():
  f=root/n;assert not f.is_symlink() and f.is_file() and H(f.read_bytes()).hex()==pin
 return root
def workspace(stack,opts):
 fx=ScopedFixture.__new__(ScopedFixture);fx.owned=[]
 stack.callback(fx.close);fx.__init__(opts.outer,mode='runtime',v3_path=FIX,v3_pin=FIXSHA)
 ws,wi=fresh('ledger');stack.callback(dispose,ws,wi)
 assets=pinned_assets()
 e=Gateway(fx,opts.outer,opts.http,opts.http_sha,opts.mcp,opts.mcp_sha,opts.control,opts.control_sha,ws,assets)
 stack.callback(e.close_processes);return e
def preflight():
 assert __debug__
 z=public_kat(V4/'authority-v4/CANONICAL-KAT.json')
 dummy=bytes(range(1,17));p=Call(HTTP,READ_TASK,dummy)
 argv=issue_args('workspace',dummy,bytes(range(32)),dummy,p)
 assert len(argv)==13 and argv[-1]=='-'and argv[4:6]==['1','2'] and argv[6]==dummy.hex()
 assert p.select(MCP).effect()==p.effect()and p.select(MCP).canonical()!=p.canonical()
 assert FIX.is_file() and hashlib.sha256(FIX.read_bytes()).hexdigest()==FIXSHA
 pinned_assets()
 return {'four_static_asset_identities_matched':True,'canonical_reference':z['result'],'native_gateway_executed':False,'owner_argv_checked':True,'fixture_sha256':FIXSHA,'main':MAIN,'prior_pr3':PR3}
def main():
 pars=argparse.ArgumentParser();pars.add_argument('--preflight',action='store_true')
 pars.add_argument('--fixture-only',action='store_true');pars.add_argument('--outer')
 for k in ('http','mcp','control'):
  pars.add_argument('--'+k,type=Path);pars.add_argument('--'+k+'-sha')
 o=pars.parse_args();r=preflight()
 if o.preflight:print(json.dumps(r,sort_keys=True));return
 assert_isolated(o.outer)
 if o.fixture_only:
  f=ScopedFixture.__new__(ScopedFixture);f.owned=[]
  try:
   f.__init__(o.outer,mode='runtime',v3_path=FIX,v3_pin=FIXSHA)
   assert len({f.member(k)for k in ROLES})==3 and len({f.roles[k]for k in ROLES})==3
   assert f.rotate('sender')==2 and len(f.prov['sender']['public'])==2
   assert f.learn('sender',install=True)==2
   print(json.dumps({**r,'actual_v3_sender_rotation_and_history_install':True,'actual_host_v3_provisioning':True,'independent_ephemeral_members':3,'gateway_untested':True},sort_keys=True))
  finally:f.close()
  return
 lab=[]
 with contextlib.ExitStack()as stack:
  w=workspace(stack,o);task,known=w.lifecycle(lab)
  w.revocation(task,known,lab);w.close_processes();z=[w.scan_response_privacy()]
  other=workspace(stack,o);assert other.fixture.a['workspace']!=w.fixture.a['workspace']
  other.rotation(lab);other.close_processes();z.append(other.scan_response_privacy())
  floor=workspace(stack,o);floor.observed_peer_floor(lab);floor.close_processes();z.append(floor.scan_response_privacy())
  print(json.dumps({'passed':lab,'counts':z,'independentPhysicalLedger':w.physical+other.physical+floor.physical,'main':MAIN,'prior_pr3':PR3,'pins':[o.http_sha,o.mcp_sha,o.control_sha],'native_gateway_executed':True,'syntheticOnly':True,'anchorConfirmed':False,'providerConnected':False},sort_keys=True))
if __name__=='__main__':main()
