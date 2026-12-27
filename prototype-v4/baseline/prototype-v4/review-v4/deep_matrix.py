#!/usr/bin/env python3
"""Deep actual V4 integration acceptance matrix, complementary to raw ingress.
Requires real native fixture/transport adapter: no mock pass and no simulated
current registry. All private tokens/scenarios in test process memory only.
Each result comes from the pinned actual native gateway service.
"""
import os,hashlib
from authority_oracle import *
from local_clients import Call
# Native adapter contract:
# world.fixture = fresh V3 Fixture; prepare(role, call, audience, request_id=None,
#  grant=None, caller=None) issues actual native challenge and real signed
#  freshness, returns .grant .request .freshness .challenge .request_id;
#  call(role,call,audience,prepared) invokes actual HTTP/MCP process;
#  success/denied normalize exact native response schema; snapshot immutable
#  inventory all owned roots; status() both native public routes; restart()
#  actual new processes; sync_trust(role, install=bool) actual V4 trusted
#  local staging/import/expect/install, not implicit V3 external revocation.
#  task image keys from actual serializer; no own fake semantics.
class Matrix:
 def __init__(self,a,b):
  self.a=a;self.b=b;self.checks=[];self.tokens=[];self.images=[]
  assert a is not b and a.fixture is not b.fixture
  assert a.fixture.a['workspace']!=b.fixture.a['workspace']
  assert a.fixture.a['genesis']!=b.fixture.a['genesis']
 def ck(self,label,v):
  assert v,label;self.checks.append(label)
 def ok(self,w,role,call,aud=HTTP,*,prepared=None,request_id=None,label,dup=False):
  p=prepared or w.prepare(role,call,aud,request_id=request_id)
  r=w.success(w.call(role,call,aud,p))
  self.ck(label+':native_success',r['duplicate']is dup and r['syntheticOnly']is True and r['anchorConfirmed']is False)
  if call.typed:self.tokens.append(call.typed)
  self.tokens.extend([p.grant,p.request,p.freshness])
  return r,p
 def fail(self,w,role,c,aud=HTTP,*,p=None,label,physical=True,semantic=None):
  q=p or w.prepare(role,c,aud)
  before=w.snapshot();r=w.call(role,c,aud,q)
  self.ck(label+':native_refusal',w.denied(r,semantic))
  if physical:self.ck(label+':exact_inventory',before==w.snapshot())
  self.tokens.extend([q.grant,q.request,q.freshness])
  if c.typed:self.tokens.append(c.typed)
  return q
 def task(self,w,r,task,issuer,worker,status,version,progress,offer,*,result=Z32,receipt=Z32,label):
  self.ck(label,w.is_task(r,task,issuer,worker,status=status,version=version,progress=progress,offer=offer,result=result,receipt=receipt))
 def read(self,w,role,task,label,aud=MCP):
  v,_=self.ok(w,role,Call(READ_TASK,task),aud,label=label);self.ck(label+':one_task',len(v['tasks'])==1);return v['tasks'][0]
 def unchanged_semantic(self,w,role,c,task,prior,*,label,semantic):
  q=self.fail(w,role,c,MCP,label=label,physical=False,semantic=semantic)
  self.ck(label+':unchanged_task_not_security_metadata',self.read(w,'sender',task,label+'-verify')==prior)
  # New signed challenge and same request ID, same effect must return stable
  # authenticated refusal (not convert another operation into a success).
  q2=w.prepare(role,c,HTTP,request_id=q.request_id)
  self.fail(w,role,c,HTTP,p=q2,label=label+'-fresh-idempotent-refusal',physical=False,semantic=semantic)
  self.ck(label+':unchanged_after_fresh_retry',self.read(w,'sender',task,label+'-retry-verify')==prior)
 def status(self,w,label):
  before=w.snapshot();r=w.status();self.ck(label+':public_projection',w.status_public(r));self.ck(label+':phys_read_only',before==w.snapshot())
 def lifecycle(self):
  w=self.a;f=w.fixture;issuer=f.member('sender');worker=f.member('recipient');other=f.member('worker')
  self.ck('separate_actual_three_endpoint_members',len({issuer,worker,other})==3)
  task=os.urandom(16);title='V4 QA synthetic snowflake ❄ '+os.urandom(8).hex();brief='Synthetic local-only café fixture '+os.urandom(12).hex()
  self.tokens.extend([title.encode(),brief.encode()]);self.status(w,'initial-status')
  off=payload(1,scopes=3,title=title,brief=brief);d=payload_digest(off)
  oc=Call(CREATE_TASK,task,worker,typed=off);q,op=self.ok(w,'sender',oc,label='full-lifecycle-offer')
  offered=q['mutation'];self.task(w,offered,task,issuer,worker,1,1,0,d,label='offered-version1')
  ac=Call(TRANSITION,task,issuer,expected_version=1,typed=payload(2,offer=d));q,_=self.ok(w,'recipient',ac,MCP,label='full-lifecycle-accept')
  accepted=q['mutation'];self.task(w,accepted,task,issuer,worker,2,2,0,d,label='accepted-version2')
  note='Synthetic progress note '+os.urandom(12).hex();self.tokens.append(note.encode())
  pc=Call(TRANSITION,task,issuer,expected_version=2,typed=payload(4,offer=d,progress=35,note=note))
  q,pr=self.ok(w,'recipient',pc,label='progress35-once');progress=q['mutation']
  self.task(w,progress,task,issuer,worker,2,3,35,d,label='progress35-version3')
  self.fail(w,'recipient',pc,p=pr,label='raw-consumed-progress-request')
  retry=w.prepare('recipient',pc,MCP,request_id=pr.request_id);q,_=self.ok(w,'recipient',pc,MCP,prepared=retry,label='fresh-progress-duplicate',dup=True)
  self.ck('progress-duplicate-exact-original-mutation',q['mutation']==progress)
  lower=Call(TRANSITION,task,issuer,expected_version=3,typed=payload(4,offer=d,progress=34,note='test-only stale percent'))
  self.unchanged_semantic(w,'recipient',lower,task,progress,label='regression-progress',semantic='Transition')
  stale=Call(TRANSITION,task,issuer,expected_version=2,typed=payload(4,offer=d,progress=70,note='test-only stale version'))
  self.unchanged_semantic(w,'recipient',stale,task,progress,label='wrong-expected-version',semantic='Version')
  wrong=Call(TRANSITION,task,issuer,expected_version=3,typed=payload(4,offer=H(b'synthetic-other-offer'),progress=70,note='test-only wrong digest'))
  self.unchanged_semantic(w,'recipient',wrong,task,progress,label='wrong-offer-commitment',semantic='Payload')
  result=H(b'synthetic-result-'+os.urandom(32));summary='Synthetic result summary '+os.urandom(12).hex();self.tokens.append(summary.encode())
  rc=Call(TRANSITION,task,issuer,expected_version=3,typed=payload(5,offer=d,result=result,summary=summary))
  q,rp=self.ok(w,'recipient',rc,MCP,label='result');completed=q['mutation']
  self.task(w,completed,task,issuer,worker,4,4,100,d,result=result,label='result-version4')
  wrong_notice=Call(TRANSITION,task,worker,expected_version=4,typed=payload(6,result=H(b'wrong-result'),receipt=H(b'synthetic-receipt')))
  self.unchanged_semantic(w,'sender',wrong_notice,task,completed,label='receipt-wrong-result',semantic='Payload')
  rr=H(b'unsigned-notice-only-'+os.urandom(32));rcpt=Call(TRANSITION,task,worker,expected_version=4,typed=payload(6,result=result,receipt=rr));q,_=self.ok(w,'sender',rcpt,label='receipt-notice')
  receipt=q['mutation'];self.task(w,receipt,task,issuer,worker,5,5,100,d,result=result,receipt=rr,label='notice-version5')
  nr,_=self.ok(w,'recipient',Call(READ_RECEIPT,task,receipt=rr),MCP,label='participant-read-notice')
  self.ck('read-notice-not-anchor-or-signed-work-receipt',w.receipt_notice_only(nr)and nr['receipt']==receipt)
  # Old result replay freshly authorized: returns original completed snapshot,
  # not silently downgrading live task. Task read still exact receipted v5.
  q,_=self.ok(w,'recipient',rc,HTTP,request_id=rp.request_id,label='old-result-fresh-logical-duplicate',dup=True)
  self.ck('old-result-original-snapshot',q['mutation']==completed)
  self.ck('latest-task-not-reverted',self.read(w,'sender',task,'read-final-current')==receipt)
  self.fail(w,'worker',Call(READ_TASK,task),p=None,label='nonparticipant-read',physical=False,semantic='NotFound')
  self.fail(w,'worker',Call(READ_RECEIPT,task,receipt=rr),MCP,label='nonparticipant-read-notice',physical=False,semantic='NotFound')
  q,_=self.ok(w,'worker',Call(LIST_TASKS,page=64),HTTP,label='nonparticipant-list')
  self.ck('nonparticipant-empty-visible-list',q['tasks']==[])
  w.restart();self.ck('cold-process-final-state',self.read(w,'recipient',task,'cold-read-final')==receipt)
  self.status(w,'cold-status');return task,receipt
 def separate_workspaces(self,task,old):
  a=self.a;b=self.b;fa=a.fixture;fb=b.fixture
  msg='Synthetic isolated second workspace '+os.urandom(12).hex();self.tokens.append(msg.encode());p=payload(1,scopes=3,title=msg,brief='distinct synthetic workspace')
  c=Call(CREATE_TASK,task,fb.member('recipient'),typed=p);prep=b.prepare('sender',c,HTTP)
  # Valid authentic workspace B caller initially has an outstanding native challenge.
  # Same actor/task coordinates in A cannot cross workspace scope.
  beforeA=a.snapshot();beforeB=b.snapshot();res=a.call('sender',c,HTTP,prep)
  self.ck('foreign-workspace-real-grant-rejected',a.denied(res));self.ck('foreign-workspace-both-states-exact',beforeA==a.snapshot()and beforeB==b.snapshot())
  q,_=self.ok(b,'sender',c,prepared=prep,label='same-id-separate-workspace-valid')
  second=q['mutation'];self.task(b,second,task,fb.member('sender'),fb.member('recipient'),1,1,0,payload_digest(p),label='second-workspace-independent-task')
  self.ck('first-workspace-still-final-v5',self.read(a,'sender',task,'first-workspace-unchanged')==old)
  self.ck('second-workspace-still-v1',self.read(b,'sender',task,'second-workspace-read')==second);return second
 def registry(self,task,expected):
  w=self.a;f=w.fixture;read=Call(READ_TASK,task)
  old=w.prepare('sender',read,HTTP);revoked_old=w.prepare('worker',read,MCP)
  self.ck('actual-v3-administrator-revoke-worker',f.revoke('worker')==2)
  # This is an explicit trusted V4 import of a known signed floor, not a
  # promise of globally instantaneous external revocation. No old fallback.
  w.sync_trust('sender',install=False);self.ck('known-signed-floor2-not-installed1',w.trust_status()==(1,2))
  self.fail(w,'sender',read,HTTP,p=old,label='known-newer-floor-refuses-old-current')
  w.sync_trust('sender',install=True)
  self.ck('exact-known-floor-installed',w.trust_status()==(2,2))
  self.ck('active-new-floor-authorized',self.read(w,'sender',task,'read-after-revoke')==expected)
  self.fail(w,'worker',read,MCP,p=revoked_old,label='revoked-worker-old-valid-pending')
  self.status(w,'status-after-revocation')
 def rotation(self,task,expected):
  # Previous V3 coordinator refuses rotation after any revoked member.
  # Rotate on separately provisioned clean workspace B, not bypass old trust.
  w=self.b;f=w.fixture;read=Call(READ_TASK,task)
  # Rotate the still-active participant; old generation freshness/grant/nonce
  # were previously valid. Newly current credentials alone can read.
  previous=w.prepare('recipient',read,MCP)
  self.ck('recipient-actual-v3-generation-before',len(f.prov['recipient']['public'])==1)
  self.ck('actual-v3-rotation-revision2',f.rotate('recipient')==2 and len(f.prov['recipient']['public'])==2)
  w.sync_trust('recipient',install=True,rotate=True)
  self.ck('actual-new-floor2-installed',w.trust_status()==(2,2))
  self.fail(w,'recipient',read,MCP,p=previous,label='rotated-old-generation-pending-refused')
  self.ck('new-generation-can-read-retained-task',self.read(w,'recipient',task,'read-after-rotation')==expected)
  # Valid grant and fresh ticket, but previous pending observation replaced.
  first=w.prepare('sender',read,HTTP);second=w.prepare('sender',read,HTTP)
  self.ck('fresh-native-challenges-distinct',first.challenge!=second.challenge)
  self.fail(w,'sender',read,HTTP,p=first,label='replaced-native-challenge-refused')
  q,_=self.ok(w,'sender',read,HTTP,prepared=second,label='exact-current-native-challenge')
  self.ck('current-task-after-floor-rotation',q['tasks']==[expected])
  self.status(w,'status-after-rotation')
 def run(self):
  task,expected=self.lifecycle();second=self.separate_workspaces(task,expected);self.registry(task,expected);self.rotation(task,second)
  for w in(self.a,self.b):self.status(w,'final-status')
  return self.checks

