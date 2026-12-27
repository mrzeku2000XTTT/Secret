#!/usr/bin/env python3
"""Independent actual transport acceptance matrix.
Requires backend fixture adapter supplied by final native CLI integration.
Never claims success from a mock: methods must invoke pinned native processes.
"""
import hashlib
from clients import *
from authority_oracle import payload, payload_digest, CREATE,READ,EVENT,RECEIPT,IDENTITY
def flip(x):assert x;return x[:-1]+bytes([x[-1]^1])
def sha(x):return hashlib.sha256(x).digest()
def run_matrix(env):
 # env provides actual owned synthetic endpoints, per-request native pending
 # challenge issuance, independently signed synthetic grant/request/freshness,
 # exact normalized native response schema, and private physical snapshots.
 issuer='sender';worker='recipient';task=bytes([0x81])*16;wrong=bytes([0x82])*16;reqid=bytes([0x91])*16
 a=env.member(issuer);b=env.member(worker);assert a!=b and len(a)==len(b)==16
 results=[]
 def check(label,cond):
  assert cond,label;results.append(label)
 def unchanged(label,snapshot):
  check(label+':all-private-files-exact',snapshot==env.snapshot())
 def error(label,r,before,semantic=None):
  # The actual native refusal schema is normalized by env (not assumed).
  check(label+':refused',env.denied(r,semantic))
  if before is not None:unchanged(label,before)
 def same_task(label,v,w):
  check(label+':original-metadata-snapshot',v==w)
 def positive(label,r,duplicate):
  q=env.success(r);check(label+':duplicate-flag',q['duplicate'] is duplicate)
  check(label+':synthetic-only',q['syntheticOnly'] is True and q['anchorConfirmed'] is False)
  return q
 title='synthetic process route test fixture'
 brief='only a locally generated harmless QA task; never execute'
 private_payload=payload(1,scopes=3,title=title,brief=brief)
 env.private_tokens.extend([title.encode(),brief.encode(),private_payload])
 c=Call(HTTP,CREATE_TASK,task,b,payload=private_payload)
 d=c.select(MCP);check('audience-independent-effect',c.effect()==d.effect() and c.canonical()!=d.canonical())
 # Exact original readiness status (both transports), before private calls.
 before=env.snapshot();status1=env.http_status(issuer);status2=env.mcp_status(issuer,modern=True);status3=env.mcp_status(issuer,modern=False)
 check('stable-public-status-no-private-fields',env.status_same(status1,status2,status3));unchanged('public-status',before)
 tools={'secret.status','secret.list_tasks','secret.read_task','secret.list_agents','secret.read_receipt','secret.create_task','secret.transition_task','secret.accept_task','secret.submit_result'}
 meta=env.mcp(issuer);before=env.snapshot()
 discover=meta.request('server/discover')['result'];check('modern-discovery-exact-supported-versions',discover['supportedVersions']==['2026-07-28','2025-11-25']and discover['cacheScope']=='private'and discover['ttlMs']==0)
 for modern in (True,False):
  q=meta.request('tools/list',modern=modern)['result'];ts=q['tools']
  check(('modern' if modern else 'legacy')+'-exact-gateway-tool-list',len(ts)==len(tools) and {t['name']for t in ts}==tools and all(t['inputSchema']['additionalProperties'] is False for t in ts))
  check(('modern' if modern else 'legacy')+'-no-challenge-mint-tool',all(t['name']!='secret.challenge'for t in ts))
 unchanged('mcp-discovery-metadata',before)
 first=env.prepare(issuer,c,reqid)
 env.private_tokens.extend([first.grant,first.request])
 baseline=env.snapshot();h=env.http(issuer);method,uri,body=c.http()
 def rawcase(label,wire,**kw):error(label,h.raw(wire,**kw),baseline)
 # Actual transport pin: exact pending request remains usable after every
 # unauthenticated or malformed real HTTP/MCP refusal.
 rawcase('http-missing-auth',h.make(method,uri,body))
 rawcase('http-missing-request',h.make(method,uri,body,first.grant))
 rawcase('http-host-rebinding',h.make(method,uri,body,first.grant,first.request,host='evil.invalid:'+str(h.port)))
 rawcase('http-foreign-origin',h.make(method,uri,body,first.grant,first.request,extra=['Origin: https://evil.invalid']))
 rawcase('http-bearer-denied',h.make(method,uri,body,first.grant,first.request,extra=['Authorization: Bearer synthetic-unused']))
 rawcase('http-cookie-denied',h.make(method,uri,body,first.grant,first.request,extra=['Cookie: synthetic=unused']))
 rawcase('http-transfer-encoding-denied',h.make(method,uri,body,first.grant,first.request,extra=['Transfer-Encoding: chunked']))
 rawcase('http-duplicate-auth-header',h.make(method,uri,body,first.grant,first.request,extra=['x-secret-grant: '+first.grant.hex()]))
 rawcase('http-duplicate-content-length',h.make(method,uri,body,first.grant,first.request,extra=['content-length: '+str(len(body))]))
 rawcase('http-percent-path-denied',h.make(method,'/v1/%61ssignments',body,first.grant,first.request))
 rawcase('http-grant-self-issue-disabled',h.make(method,'/v1/connection-grants',b'{}',first.grant,first.request))
 bad=wire_json({**json.loads(body),'workspace':(bytes([0x93])*16).hex()})
 rawcase('http-unauthorized-body-workspace-field',h.make(method,uri,bad,first.grant,first.request))
 altered={**json.loads(body),'task':wrong.hex()}
 rawcase('http-signed-task-id-rebind',h.make(method,uri,wire_json(altered),first.grant,first.request))
 duplicate=b'{"task":"'+task.hex().encode()+b'","task":"'+wrong.hex().encode()+b'","peer":"'+b.hex().encode()+b'","payload":"'+private_payload.hex().encode()+b'"}'
 rawcase('http-duplicate-json-task-denied',h.make(method,uri,duplicate,first.grant,first.request))
 rawcase('http-wrong-grant-signature',h.make(method,uri,body,flip(first.grant),first.request))
 rawcase('http-wrong-caller-signature',h.make(method,uri,body,first.grant,flip(first.request)))
 # Independently signed valid-but-unauthorized grants, same pending
 # challenge; runtime denies owner anchor/task scope & missing operation.
 other=env.resign(first,workspace=bytes([0xa1])*16)
 error('http-signed-wrong-workspace',h.call(c,other.grant,other.request),baseline)
 read_only=env.resign(first,permissions=READ,offer_scope=0,event_mask=0)
 error('http-signed-read-grant-cannot-create',h.call(c,read_only.grant,read_only.request),baseline)
 scoped=env.resign(first,wide=False,task=wrong,permissions=CREATE,offer_scope=3,event_mask=0)
 error('http-other-task-scoped-grant',h.call(c,scoped.grant,scoped.request),baseline)
 m=env.mcp(issuer)
 error('mcp-http-signed-audience-replay',m.call(d,first.grant,first.request),baseline)
 tool,args=d.mcp(first.grant,first.request)
 error('mcp-extra-workspace-arg',m.request('tools/call',dict(name=tool,arguments={**args,'workspace':wrong.hex()}),modern=True),baseline)
 error('mcp-unknown-challenge-tool',m.request('tools/call',dict(name='secret.challenge',arguments=args),modern=True),baseline)
 error('mcp-wrong-request-version',m.request('tools/call',dict(name=tool,arguments=args,_meta={**MODERN,'io.modelcontextprotocol/protocolVersion':'1900-01-01'})),baseline)
 error('mcp-missing-modern-caps',m.request('tools/call',dict(name=tool,arguments=args,_meta={'io.modelcontextprotocol/protocolVersion':'2026-07-28'})),baseline)
 # Actual fragmented native HTTP create, one effect.
 p=h.make(method,uri,body,first.grant,first.request,extra=[f'Origin: http://127.0.0.1:{h.port}'])
 q=positive('http-fragmented-create',h.raw(p,pieces=[5,15,200,501]),False);offered=q['mutation']
 check('created-once',env.is_task(offered,task,a,b,status=1,version=1,progress=0,offer=payload_digest(private_payload)))
 prior=env.snapshot()
 error('http-exact-old-signed-wire-replayed',h.call(c,first.grant,first.request),prior)
 # A fresh signed MCP retry of the same logical request can succeed only
 # with a new pending one-use challenge, separate audience, same effect.
 fresh=env.prepare(issuer,d,reqid)
 check('different-signed-audience-fresh-challenge',fresh.request!=first.request and fresh.challenge!=first.challenge)
 q2=positive('mcp-same-effect-new-authorized-retry',m.call(d,fresh.grant,fresh.request),True)
 same_task('mcp-cross-transport-duplicate',q2['mutation'],offered)
 old=env.snapshot();error('mcp-exact-old-signed-wire-replayed',m.call(d,fresh.grant,fresh.request),old)
 # Same request ID with different valid effect conflicts; challenge may
 # be retired by real authenticated conflict, so check task version not
 # unchanged physical ledger in this case.
 other_payload=payload(1,scopes=3,title=title,brief='other harmless synthetic effect')
 conflicting=Call(MCP,CREATE_TASK,wrong,b,payload=other_payload)
 retry=env.prepare(issuer,conflicting,reqid)
 error('mcp-idempotency-conflicting-effect',m.call(conflicting,retry.grant,retry.request),None)
 listed=Call(HTTP,LIST_TASKS,cursor=0,page=64)
 freshlist=env.prepare(issuer,listed)
 qr=positive('http-list-only-one-task',h.call(listed,freshlist.grant,freshlist.request),False)
 check('one-logical-create-only',qr['tasks']==[offered] and qr['nextCursor'] is None)
 # The wrong lifecycle alias must not consume a properly issued Accept.
 acc_payload=payload(2,offer=payload_digest(private_payload));accept=Call(MCP,TRANSITION,task,a,version=1,payload=acc_payload)
 accept_r=env.prepare(worker,accept);mw=env.mcp(worker);prior=env.snapshot()
 error('mcp-submit-result-alias-refuses-accept-tag',mw.call(accept,accept_r.grant,accept_r.request,alias='secret.submit_result'),prior)
 q3=positive('mcp-legacy-accept-after-refusal',mw.call(accept,accept_r.grant,accept_r.request,alias='secret.accept_task',modern=False),False)
 accepted=q3['mutation'];check('single-accept-advances-version',env.is_task(accepted,task,a,b,status=2,version=2,progress=0,offer=payload_digest(private_payload)))
 # Fresh cross-transport worker repeat; same operation/request ID, new
 # audience, no version or metadata change.
 ac2=accept.select(HTTP);r2=env.prepare(worker,ac2,accept_r.request_id)
 q4=positive('http-cross-transport-accept-retry',env.http(worker).call(ac2,r2.grant,r2.request),True)
 same_task('accept-duplicate-original-snapshot',q4['mutation'],accepted)
 # Explicit new process same private shared storage, no test state restore.
 env.restart(issuer,MCP)
 rd=Call(MCP,READ_TASK,task=task);r=env.prepare(issuer,rd)
 q5=positive('mcp-cold-process-read',env.mcp(issuer).call(rd,r.grant,r.request,modern=False),False)
 check('cold-process-persisted-version2',q5['tasks']==[accepted])
 env.private_tokens.extend([fresh.request,fresh.grant,other.request,other.grant,read_only.request,read_only.grant,scoped.request,scoped.grant,other_payload,accept_r.request,accept_r.grant,acc_payload,r2.request,r2.grant])
 return results
