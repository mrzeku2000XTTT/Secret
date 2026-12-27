#!/usr/bin/env python3
"""Local typed API contract conformance; no exploitation or external targets.
Duplicate input examples repeat the *same* value, not conflicting framing.
All fixtures and credentials are transient, owned, and synthetic.
"""
import argparse,contextlib,hashlib,json,os
from pathlib import Path
from native_gateway_qa import *
from clients import wire_json
from authority_oracle import READ
def run(o):
 preflight();assert_isolated(o.outer)
 with contextlib.ExitStack()as stack:
  w=workspace(stack,o);other=workspace(stack,o);seen=[]
  a,b=w.members();ta=os.urandom(16);rid=os.urandom(16)
  offer=payload(1,scopes=3,title='Synthetic ordinary task',brief='Private conformance draft')
  c=Call(HTTP,CREATE_TASK,ta,b,payload=offer);p=w.prepare('sender',c,rid)
  otherp=other.prepare('sender',c,rid)
  http=w.http('sender');m=w.mcp('sender');method,uri,body=c.http()
  rd=lambda who:bounded_read(who.ws/'gateway.ledger',524288)
  def before():return(rd(w),rd(other))
  def no_effect(label,fn):
   start=before();res=fn();assert w.denied(res),label+' did not refuse'
   assert start==before(),label+' changed task ledger';seen.append(label)
  no_effect('missing_scoped_credentials',lambda:http.raw(http.make(method,uri,body)))
  no_effect('independently_signed_other_workspace_request',lambda:w.deliver('sender',c,otherp))
  no_effect('signed_http_request_used_as_mcp',lambda:m.call(c.select(MCP),p.grant,p.request))
  read=Call(HTTP,READ_TASK,ta)
  no_effect('read_operation_not_signed_create_operation',lambda:http.call(read,p.grant,p.request))
  different=Call(HTTP,CREATE_TASK,os.urandom(16),b,payload=offer)
  no_effect('another_task_id_not_the_signed_task',lambda:http.call(different,p.grant,p.request))
  altered=payload(1,scopes=3,title='Updated ordinary task',brief='Revised draft content')
  newbody=Call(HTTP,CREATE_TASK,ta,b,payload=altered)
  no_effect('edited_payload_not_covered_by_prior_request_signature',lambda:http.call(newbody,p.grant,p.request))
  readp=w.resign(p,permissions=READ,offer_scope=0,event_mask=0)
  no_effect('valid_caller_with_read_only_grant_cannot_create',lambda:http.call(c,readp.grant,readp.request))
  no_effect('caller_signature_for_different_valid_grant',lambda:http.call(c,readp.grant,p.request))
  no_effect('duplicate_same_value_grant_header',lambda:http.raw(http.make(method,uri,body,p.grant,p.request,extra=['X-Secret-Grant: '+p.grant.hex()])))
  no_effect('duplicate_same_value_content_length',lambda:http.raw(http.make(method,uri,body,p.grant,p.request,extra=['Content-Length: '+str(len(body))])))
  # Positive old challenge still valid: easy to distinguish a blanket rejecting server
  # from real contract checks; don't score this repeat as a new capability.
  accepted=w.success(w.deliver('sender',c,p));assert not accepted['duplicate']and accepted['mutation']['version']==1
  no_effect('consumed_exact_signed_create_again',lambda:w.deliver('sender',c,p))
  offered=accepted['mutation']
  c2=Call(MCP,LIST_TASKS,cursor=0,page=1);p2=w.prepare('sender',c2)
  tool,args=c2.mcp(p2.grant,p2.request)
  def duplicate_page():
   # Only repeat an innocuous equal page-size field. No hand-crafted wire length,
   # no alternate parsing strategy, no traffic outside isolated stdio.
   m.n+=1;m.calls+=1
   q=wire_json(dict(jsonrpc='2.0',id=m.n,method='tools/call',params=dict(name=tool,arguments=args)))
   token=b'"page":1';assert q.count(token)==1
   m.write(q.replace(token,b'"page":1,"page":1')+b'\n');r=m.receive()
   assert r['jsonrpc']=='2.0' and r['id']==m.n;return r
  no_effect('duplicate_same_value_mcp_tool_argument',duplicate_page)
  page=w.success(w.deliver('sender',c2,p2));assert page['tasks']==[offered]
  ac=Call(HTTP,TRANSITION,ta,a,version=2,payload=payload(2,offer=payload_digest(offer)))
  ap=w.prepare('recipient',ac);prev=rd(w)
  assert w.denied(w.deliver('recipient',ac,ap))
  new=rd(w)
  # This one is a signed semantic refusal. Its challenge/replay metadata may be
  # persisted. Compare the one saved task record itself, not the whole ledger.
  def image(raw):
   assert H(raw[:-32])==raw[-32:] and int.from_bytes(raw[46:48],'little')==1
   x=94+int.from_bytes(raw[44:46],'little');return raw[x:x+188]
  assert image(prev)==image(new) and w.read('sender',ta)==offered
  seen.append('valid_request_wrong_expected_version_keeps_previous_task_record')
  w.close_processes();other.close_processes()
  scope='Exact final native transport rejection conformance; not exploit reproduction, security audit or production proof. Equal duplicate fields only.'
  return {'scope':scope,'passed':seen,'groups':len(seen),'pins':[o.http_sha,o.mcp_sha,o.control_sha],'main':MAIN,'priorPR3':PR3,'syntheticOnly':True,'anchorConfirmed':False,'errorsIntentionallyGeneric':True,'nativeProcessCounts':w.scan_response_privacy(),'otherWorkspaceProcessCounts':other.scan_response_privacy()}
if __name__=='__main__':
 c=argparse.ArgumentParser();c.add_argument('--outer',required=True)
 for k in ('http','mcp','control'):c.add_argument('--'+k,type=Path,required=True);c.add_argument('--'+k+'-sha',required=True)
 print(json.dumps(run(c.parse_args()),sort_keys=True))
