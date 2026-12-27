#!/usr/bin/env python3
"""Real process fixture adapter boundary for the independent ingress matrix.
Backend owner must implement the explicit native control/launch methods;
these have no synthetic/mock success fallback. Exact CLI integration separate.
"""
from pathlib import Path
from dataclasses import dataclass
import os,re,secrets,sys,hashlib,base64
sys.dont_write_bytecode=True
from clients import *
from authority_oracle import public
from local_clients import inventory
@dataclass(frozen=True)
class Attempt:
 role:str
 call:Call
 request_id:bytes
 grant:bytes
 request:bytes
 challenge:bytes
class NativeEnvironment:
 def __init__(self,fixture,outer,http_binary,http_sha,mcp_binary,mcp_sha):
  self.fixture=fixture;self.outer=outer;self.private_tokens=[]
  self.hp=self.checked(http_binary,http_sha);self.mp=self.checked(mcp_binary,mcp_sha)
  self.hsha=http_sha;self.msha=mcp_sha;self.h={};self.m={};self.closed=[];self.ids=set();self.challenges=set();self.control_calls=0
  self.ready_pattern=r'SECRET_LOCAL_GATEWAY http://127\.0\.0\.1:(\d+)'
  self.private_tokens.extend(self.fixture.private_markers())
 @staticmethod
 def checked(path,pin):
  p=Path(path).resolve(strict=True);assert re.fullmatch('[0-9a-f]{64}',pin)and hashlib.sha256(p.read_bytes()).hexdigest()==pin
  return p
 def member(self,r):return self.fixture.member(r)
 # Concrete owner-local integration must be exact from final Blood native
 # code, never infer authorization from a command role or Python assertion.
 def http_args(self,r):raise NotImplementedError('owner ABI required')
 def mcp_args(self,r):raise NotImplementedError('owner ABI required')
 def issue_challenge(self,r,c,request_id,caller_pk):raise NotImplementedError('native owner challenge ABI required')
 def install_freshness(self,r,wire):raise NotImplementedError('native trust staging ABI required')
 def root_paths(self):raise NotImplementedError('private owner-created roots ABI required')
 def http(self,r):
  if r not in self.h:
   assert self.checked(self.hp,self.hsha)==self.hp
   self.h[r]=Http(self.hp,self.http_args(r),self.outer,self.ready_pattern).__enter__()
  return self.h[r]
 def mcp(self,r):
  if r not in self.m:
   assert self.checked(self.mp,self.msha)==self.mp
   self.m[r]=Mcp(self.mp,self.mcp_args(r),self.outer).__enter__()
   self.m[r].init()
  return self.m[r]
 def restart(self,r,audience):
  q=self.h if audience==HTTP else self.m;assert r in q
  obj=q.pop(r);obj.__exit__(None,None,None);self.closed.append(obj)
  return self.http(r)if audience==HTTP else self.mcp(r)
 def prepare(self,r,c,request_id=None):
  # No local mock challenge. The actual native owner control issues one and
  # the independent oracle signs exact current synthetic scope and ticket.
  assert isinstance(c,Call)
  rid=request_id or secrets.token_bytes(16);assert len(rid)==16 and any(rid)
  pk=public(self.fixture.callers[r]);v=self.issue_challenge(r,c,rid,pk)
  ch=v['value'];assert isinstance(ch,bytes)and len(ch)==32 and any(ch)and ch not in self.challenges
  self.challenges.add(ch)
  assert v['issued']<=self.fixture.tick()<v['expiry'] and v['expiry']-v['issued']<=60
  f=self.fixture.freshness(r,ch);self.install_freshness(r,f)
  g=self.fixture.grant(r);req=self.fixture.sign(r,g,rid,c.canonical(),ch)
  assert len(g)==304 and len(req)==293
  self.private_tokens.extend((g,req,f,ch))
  return Attempt(r,c,rid,g,req,ch)
 def resign(self,attempt,**override):
  # Actual issued pending challenge retained; re-sign structurally valid
  # wrong capability as the same independent synthetic owner/caller.
  assert isinstance(attempt,Attempt)
  g=self.fixture.grant(attempt.role,**override)
  req=self.fixture.sign(attempt.role,g,attempt.request_id,attempt.call.canonical(),attempt.challenge)
  self.private_tokens.extend((g,req))
  return Attempt(attempt.role,attempt.call,attempt.request_id,g,req,attempt.challenge)
 def snapshot(self):
  return {k:inventory(Path(p))for k,p in self.root_paths().items()}
 def http_status(self,r):return self.http(r).raw(self.http(r).make('GET','/v1/status'))
 def mcp_status(self,r,modern):return self.mcp(r).request('tools/call',dict(name='secret.status',arguments={}),modern=modern)
 @staticmethod
 def read_body(response):
  if isinstance(response,tuple):
   status,headers,body=response
   assert status==200 and headers['content-type'].startswith('application/json');return json_strict(body)
  assert 'error'not in response and 'result'in response
  z=response['result'];assert z['isError']is False and len(z['content'])==1 and z['content'][0]['type']=='text'
  return json_strict(z['content'][0]['text'])
 def status_same(self,*rs):
  try:
   r=[self.read_body(x)for x in rs]
   return all(x==r[0]for x in r)and r[0]=={"project":"Secret","protocolCore":"Blood","mode":"local-readiness","messageDelivery":False,"authenticatedAgents":False,"kaspaAnchor":"unconfirmed","settlementEnabled":False}
  except (AssertionError,ValueError,KeyError,TypeError):return False
 def denied(self,response,semantic=None):
  # Transport deliberately redacts backend-specific error reasons;
  # semantic denial means actual refusal, not a claimed internal enum.
  if semantic is not None:raise AssertionError('do not infer private semantics from generic transport denial')
  if isinstance(response,tuple):
   code,headers,body=response
   return code in (400,403,404,405,409,413)and b'"ok":true'not in body and b'"duplicate":true'not in body
  return 'result'not in response and response.get('error',{}).get('code')in(-32600,-32601,-32602,-32003,-32022,-32700)
 def success(self,response):
  r=self.read_body(response)
  # Concrete backend schema frozen by source; do not fall back among names.
  assert set(r)>= {'duplicate','mutation','tasks','nextCursor','syntheticOnly','anchorConfirmed'}
  assert isinstance(r['tasks'],list)and type(r['duplicate'])is bool
  return r
 @staticmethod
 def is_task(t,task,issuer,worker,*,status,version,progress,offer):
  return isinstance(t,dict)and t['id']==task.hex()and t['issuer']==issuer.hex()and t['worker']==worker.hex()and (t['status'],t['version'],t['progress'],t['offerDigest'])==(status,version,progress,offer.hex())
 def close_processes(self):
  for q in [self.h,self.m]:
   for obj in q.values():obj.__exit__(None,None,None);self.closed.append(obj)
   q.clear()
 def scan_response_privacy(self):
  # Never serialize sensitive values/paths or raw protocol logs.
  assert not self.h and not self.m
  blobs=[b for p in self.closed for b in [*p.responses,*p.logs]]
  known=set()
  for x in self.private_tokens:
   if not isinstance(x,bytes)or len(x)<16:continue
   known.update((x,x.hex().encode(),x.hex().upper().encode(),base64.b64encode(x),base64.urlsafe_b64encode(x)))
  hits=sum(x in b for x in known for b in blobs)
  assert hits==0,'private synthetic material or signed request leaked into response/log'
  return dict(scannedBlobs=len(blobs),knownPatterns=len(known),sensitiveHits=hits,httpCalls=sum(p.calls for p in self.closed if isinstance(p,Http)),mcpCalls=sum(p.calls for p in self.closed if isinstance(p,Mcp)),ownerControlCalls=self.control_calls,uniqueChallenges=len(self.challenges))
