#!/usr/bin/env python3
"""Functional conformance of actual Blood services. Disposable synthetic identities, loopback only."""
import argparse, contextlib, hashlib, json, os, subprocess, sys
from pathlib import Path
sys.dont_write_bytecode=True
def main():
 p=argparse.ArgumentParser()
 p.add_argument('--qa-dir',type=Path,required=True);p.add_argument('--outer',required=True)
 for k in ('http','mcp','control','sealer'):
  p.add_argument('--'+k,type=Path,required=True);p.add_argument('--'+k+'-sha',required=True)
 opts=p.parse_args()
 assert __debug__
 for n in ('http','mcp','control','sealer'):
  f=getattr(opts,n);assert f.is_file()and not f.is_symlink() and hashlib.sha256(f.read_bytes()).hexdigest()==getattr(opts,n+'_sha')
 sys.path.insert(0,str(opts.qa_dir));import native_gateway_qa as qa
 from dataclasses import replace
 from authority_oracle import READ,receipt_sig_input
 from clients import wire_json
 qa.preflight();qa.assert_isolated(opts.outer)
 labels=[]
 with contextlib.ExitStack() as s:
  w=qa.workspace(s,opts);other=qa.workspace(s,opts);a,b=w.members();task=os.urandom(16);rid=os.urandom(16)
  typed=qa.payload(1,scopes=3,title='Unpublished synthetic title',brief='Private local verification, not sent in clear')
  c=qa.Call(qa.HTTP,qa.CREATE_TASK,task,b,payload=typed);auth=w.prepare('sender',c,rid);alt=other.prepare('sender',c,rid)
  def seal(call,attempt,exp=None):
   e=int.from_bytes(attempt.request[221:229],'little') if exp is None else exp
   t=subprocess.run([str(opts.sealer),str(w.fixture.roles['sender']),call.peer.hex(),call.task.hex(),attempt.request_id.hex(),'00'*16,str(call.version+1),str(e),call.payload.hex()],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
   assert t.returncode==0 and not t.stderr;raw=bytes.fromhex(t.stdout.decode('ascii').strip());assert raw.startswith(b'SECRETV1')and typed not in raw;return raw
  original=seal(c,auth);method,path,_=c.http()
  def submit(who,attempt,frame,task_id=task):
   body=wire_json(dict(task=task_id.hex(),peer=b.hex(),payload=frame.hex()))
   return who.http('sender').raw(who.http('sender').make(method,path,body,attempt.grant,attempt.request))
  def refused(label,call):
   before=(w.snapshot(),other.snapshot());assert w.denied(call()),label+' not refused';assert before==(w.snapshot(),other.snapshot()),label+' changed a private root';labels.append(label)
  refused('canonical task plaintext not accepted on write',lambda:submit(w,auth,typed))
  refused('missing portion of encrypted packet',lambda:submit(w,auth,original[:-3]))
  refused('matching route, independently provisioned wrong workspace credential',lambda:submit(w,alt,original))
  readonly=w.resign(auth,permissions=READ,offer_scope=0,event_mask=0)
  refused('valid read-only capability cannot write',lambda:submit(w,readonly,original))
  changed=replace(c,payload=qa.payload(1,scopes=3,title='Other synthetic action',brief='private'))
  other_packet=seal(changed,auth)
  refused('separately signed encrypted content is not the caller-approved content',lambda:submit(w,auth,other_packet))
  expired=seal(c,auth,w.fixture.tick()-1)
  refused('expired authentic endpoint envelope',lambda:submit(w,auth,expired))
  refused('correct signed encrypted action presented at a different task',lambda:submit(w,auth,original,os.urandom(16)))
  no=lambda: (w.status(),other.status())
  before=(w.snapshot(),other.snapshot());no();assert before==(w.snapshot(),other.snapshot());labels.append('status physically read-only on both services and two workspaces')
  q=w.success(submit(w,auth,original));assert q['duplicate'] is False and q['mutation']['version']==1
  commit=bytes.fromhex(q['deliveryReceiptCommitment']);sig=bytes.fromhex(q['deliveryReceiptSignature']);assert len(commit)==32 and len(sig)==64
  from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
  Ed25519PublicKey.from_public_bytes(w.fixture.prov['sender']['public'][-1]).verify(sig,receipt_sig_input(commit))
  labels.append('original encrypted content accepted once after all denials; receipt signature verified')
  # A transition expecting a nonexistent version is a semantic refusal too.
  corr=auth.request_id
  t=qa.Call(qa.MCP,qa.TRANSITION,task,a,version=7,payload=qa.payload(2,offer=qa.payload_digest(typed)))
  ap=w.prepare('recipient',t);exp=int.from_bytes(ap.request[221:229],'little')
  rr=subprocess.run([str(opts.sealer),str(w.fixture.roles['recipient']),t.peer.hex(),t.task.hex(),ap.request_id.hex(),corr.hex(),str(t.version+1),str(exp),t.payload.hex()],capture_output=True,timeout=8)
  assert rr.returncode==0 and not rr.stderr;serialized=rr.stdout.decode('ascii').strip();tk,ar=t.mcp(ap.grant,ap.request);ar['payload']=serialized
  refused('wrong expected task version, authorized encrypted transition on MCP leaves all roots unchanged',lambda:w.mcp('recipient').request('tools/call',dict(name=tk,arguments=ar),modern=True))
  w.close_processes()
  assert w.read('sender',task)==q['mutation']
  labels.append('cold/scoped MCP read still returns original committed task')
 return {'passed':labels,'assertionGroups':len(labels),'syntheticOnly':True,'liveNetwork':False,'settlement':False,'binarySHA256':{k:getattr(opts,k+'_sha') for k in ('http','mcp','control','sealer')}}
if __name__=='__main__': print(json.dumps(main(),indent=2,sort_keys=True))
