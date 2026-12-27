#!/usr/bin/env python3
"""Exact request replay grants only the matching bounded receipt, never future authority."""
import argparse,contextlib,dataclasses,hashlib,json,os,secrets,sys,time
from pathlib import Path
sys.dont_write_bytecode=True
parser=argparse.ArgumentParser()
parser.add_argument('--qa',required=True,type=Path)
parser.add_argument('--outer',required=True)
for k in ('http','mcp','control','sealer'):
 parser.add_argument('--'+k,type=Path,required=True);parser.add_argument('--'+k+'-sha',required=True)
opts=parser.parse_args();sys.path.insert(0,str(opts.qa.resolve()/'preack-final'))
from verify_authenticated import sealed,send_http
from verify_preack import workspace,Call,HTTP,CREATE_TASK,payload,assert_isolated
from authority_oracle import REQUEST,request_body,sign_body
assert __debug__;assert_isolated(opts.outer)
results={}
def attempt(mode):
 with contextlib.ExitStack() as st:
  w=workspace(st,opts);c=Call(HTTP,CREATE_TASK,secrets.token_bytes(16),w.member('recipient'),payload=payload(1,scopes=3,title='Reviewed test offer',brief='Private offline smoke test'))
  a=w.prepare('sender',c); now=int(time.time());end=now+(5 if mode=='expiry' else 27)
  a=dataclasses.replace(a,request=sign_body(w.fixture.callers['sender'],REQUEST,request_body(a.grant,a.request_id,c.canonical(),a.challenge,now,end)))
  packet=sealed(w,c,a,opts)
  q=w.read_body(send_http(w,c,a,packet));assert q.get('duplicate') is False and q['mutation']['version']==1 and len(q['deliveryReceiptSignature'])==128
  def bytes_before():return (w.ws/'gateway.ledger').read_bytes()
  ledger=bytes_before();w.restart('sender',HTTP)
  q2=w.read_body(send_http(w,c,a,packet));assert q2==dict(q,duplicate=True) and bytes_before()==ledger
  results[mode+'_identical_cold_http_retry_returned_same_signed_receipt_without_ledger_change']=True
  if mode=='expiry':
   delay=max(0,end+1-time.time());assert delay<=7;time.sleep(delay)
  else:
   assert w.fixture.revoke('sender')==2
   w.observe('sender',2)
   # The gateway's owner has explicitly staged the newer signed floor. No
   # stale request is allowed to use its cached prior signed receipt.
   assert w.registry_status()==(1,2)
  before=w.snapshot()
  res=send_http(w,c,a,packet)
  assert w.denied(res) and w.snapshot()==before and bytes_before()==ledger
  results[mode+'_same_request_denied_no_files_changed']=True
  w.close_processes()
attempt('revocation');attempt('expiry')
print(json.dumps({'scope':'synthetic, real loopback HTTP; post-commit byte-identical replay across cold service restart','exactBinaries':{k:getattr(opts,k+'_sha') for k in ('http','mcp','control','sealer')},'checks':results,'settlement':False},indent=2))
