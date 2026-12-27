#!/usr/bin/env python3
"""Independent synthetic-only actual process clients; transport only.
No provider login, external DNS/socket, production key, funds, task executor,
or accepted server/error inference. Only local original ABI routes.
"""
import fcntl,hashlib,json,os,re,select,socket,struct,subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
import sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'review-v4'))
from authority_oracle import (HTTP,MCP,LIST_TASKS,READ_TASK,CREATE_TASK,TRANSITION,LIST_AGENTS,READ_RECEIPT,Z16,Z32,binding,payload_digest,effect_digest)
MODERN={"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}
def wire_json(v):return json.dumps(v,separators=(',',':'),ensure_ascii=True).encode('ascii')
def assert_isolated(outer):
 assert outer and os.readlink('/proc/self/ns/net')!=outer,'fresh isolated network namespace required'
 assert [l.split(':',1)[0].strip()for l in Path('/proc/net/dev').read_text().splitlines()[2:]]==['lo']
 with socket.socket(socket.AF_INET,socket.SOCK_DGRAM)as s:
  f=struct.unpack('16sh',fcntl.ioctl(s.fileno(),0x8913,struct.pack('16sh',b'lo',0))[:18])[1]
  if not f&1:fcntl.ioctl(s.fileno(),0x8914,struct.pack('16sh',b'lo',f|1))
 for row in Path('/proc/net/route').read_text().splitlines()[1:]:
  z=row.split();assert not z or(z[0]=='lo' and z[1]!='00000000')
 # No default IPv6 route, no non-loopback interface permitted.
 for row in Path('/proc/net/ipv6_route').read_text().splitlines():
  x=row.split()
  if x:assert x[-1]=='lo'
 os.umask(0o077)
def read_line(stream,limit=65536,timeout=12):
 out=bytearray()
 while len(out)<limit:
  ready,_,_=select.select([stream],[],[],timeout);assert ready,'bounded native response timeout'
  b=os.read(stream.fileno(),1);assert b,'unexpected native stdout EOF'
  if b==b'\n':return bytes(out)
  out+=b
 raise AssertionError('oversized native response')
def json_strict(raw):
 def pairs(rows):
  d={}
  for k,v in rows:
   assert k not in d,'duplicate native response key';d[k]=v
  return d
 return json.loads(raw,object_pairs_hook=pairs)
@dataclass(frozen=True)
class Call:
 audience:int
 operation:int
 task:bytes=Z16
 peer:bytes=Z16
 receipt:bytes=Z32
 cursor:int=0
 page:int=0
 version:int=0
 payload:bytes=b''
 def canonical(self):
  kind=self.payload[8]if self.payload else 0
  requested=self.payload[9]if kind==1 else 0
  return binding(audience=self.audience,operation=self.operation,task=self.task,peer=self.peer,receipt=self.receipt,cursor=self.cursor,page=self.page,expected_version=self.version,kind=kind,requested_scopes=requested,payload_digest=payload_digest(self.payload)if self.payload else Z32)
 def effect(self):return effect_digest(self.canonical())
 def select(self,audience):
  return Call(audience,self.operation,self.task,self.peer,self.receipt,self.cursor,self.page,self.version,self.payload)
 def http(self):
  assert self.audience==HTTP;self.canonical();task=self.task.hex();peer=self.peer.hex();payload=self.payload.hex()
  if self.operation==LIST_TASKS:return 'GET',f'/v1/assignments?cursor={self.cursor}&page={self.page}',b''
  if self.operation==LIST_AGENTS:return 'GET',f'/v1/agents?cursor={self.cursor}&page={self.page}',b''
  if self.operation==READ_TASK:return 'GET',f'/v1/assignments/{task}',b''
  if self.operation==READ_RECEIPT:return 'GET',f'/v1/receipts/{self.receipt.hex()}?task={task}',b''
  if self.operation==CREATE_TASK:return 'POST','/v1/assignments',wire_json(dict(task=task,peer=peer,payload=payload))
  assert self.operation==TRANSITION;return 'POST',f'/v1/assignments/{task}/events',wire_json(dict(peer=peer,expectedVersion=self.version,payload=payload))
 def mcp(self,grant,request,alias=None):
  assert self.audience==MCP and len(grant)==304 and len(request)==293;self.canonical()
  a=dict(grant=grant.hex(),request=request.hex());task=self.task.hex();peer=self.peer.hex();pay=self.payload.hex()
  if self.operation in(LIST_TASKS,LIST_AGENTS):
   a.update(cursor=self.cursor,page=self.page);tool='secret.list_tasks'if self.operation==LIST_TASKS else'secret.list_agents'
  elif self.operation==READ_TASK:a.update(task=task);tool='secret.read_task'
  elif self.operation==READ_RECEIPT:a.update(task=task,receipt=self.receipt.hex());tool='secret.read_receipt'
  elif self.operation==CREATE_TASK:a.update(task=task,peer=peer,payload=pay);tool='secret.create_task'
  else:
   assert self.operation==TRANSITION;a.update(task=task,peer=peer,expectedVersion=self.version,payload=pay);tool=alias or 'secret.transition_task'
   assert tool in ('secret.transition_task','secret.accept_task','secret.submit_result')
  return tool,a
class Http:
 def __init__(self,binary,args,outer,ready_regex):
  assert_isolated(outer);self.binary=str(binary);self.args=list(map(str,args));self.regex=re.compile(ready_regex);self.proc=None;self.port=None;self.responses=[];self.logs=[];self.calls=0
 def __enter__(self):
  self.proc=subprocess.Popen([self.binary,*self.args],stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
  try:
   line=read_line(self.proc.stdout,512);self.logs.append(line);m=self.regex.fullmatch(line.decode('ascii'))
   assert m,'actual gateway did not advertise expected localhost-only readiness'
   self.port=int(m[1]);assert 1<=self.port<=65535
   return self
  except BaseException:
   self.__exit__(*sys.exc_info());raise
 def make(self,method,path,body=b'',grant=None,request=None,extra=(),host=None):
  assert self.port and len(body)<=32768 and '\r'not in path and '\n'not in path
  lines=[f'{method} {path} HTTP/1.1',f'Host: {host or "127.0.0.1:"+str(self.port)}','Connection: close']
  if grant is not None:lines.append('X-Secret-Grant: '+grant.hex())
  if request is not None:lines.append('X-Secret-Request: '+request.hex())
  if method=='POST' or body:lines+=['Content-Type: application/json','Content-Length: '+str(len(body))]
  lines.extend(extra)
  return ('\r\n'.join(lines)+'\r\n\r\n').encode('ascii')+body
 def raw(self,wire,pieces=None,shutdown=False):
  assert self.proc and self.proc.poll() is None and self.port and len(wire)<=65536
  self.calls+=1
  with socket.socket(socket.AF_INET,socket.SOCK_STREAM)as s:
   s.settimeout(12);s.connect(('127.0.0.1',self.port))
   if pieces:
    at=0
    for n in pieces:
     assert n>0;s.sendall(wire[at:at+n]);at+=n
    s.sendall(wire[at:])
   else:s.sendall(wire)
   if shutdown:s.shutdown(socket.SHUT_WR)
   raw=bytearray()
   while True:
    x=s.recv(65536)
    if not x:break
    raw+=x;assert len(raw)<4194304+16384
  raw=bytes(raw);assert b'\r\n\r\n'in raw
  head,body=raw.split(b'\r\n\r\n',1);lines=head.decode('ascii').split('\r\n')
  match=re.fullmatch(r'HTTP/1\.1 (\d+) .+',lines[0]);assert match
  status=int(match[1]);headers={}
  for h in lines[1:]:
   k,v=h.split(':',1);k=k.lower();assert k not in headers;headers[k]=v.strip()
  assert headers.get('content-length')==str(len(body))
  assert headers.get('cache-control')=='no-store'and headers.get('x-content-type-options')=='nosniff'
  assert headers.get('connection')=='close'and 'location'not in headers and 'set-cookie'not in headers and 'access-control-allow-origin'not in headers
  self.responses.append(raw)
  return status,headers,body
 def call(self,c,grant,request,**kw):
  method,path,body=c.http();return self.raw(self.make(method,path,body,grant,request,**kw))
 def __exit__(self,*exc):
  if self.proc:
   if self.proc.poll()is None:
    self.proc.terminate()
    try:self.proc.wait(timeout=4)
    except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait(timeout=4)
   self.logs.extend((self.proc.stdout.read(),self.proc.stderr.read()))
class Mcp:
 def __init__(self,binary,args,outer):
  assert_isolated(outer);self.binary=str(binary);self.args=list(map(str,args));self.proc=None;self.calls=0;self.n=0;self.responses=[];self.logs=[]
 def __enter__(self):
  self.proc=subprocess.Popen([self.binary,*self.args],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0);return self
 def write(self,raw,split=False):
  assert self.proc and self.proc.poll()is None and len(raw)<=32768
  if split:self.proc.stdin.write(raw[:7]);self.proc.stdin.flush();self.proc.stdin.write(raw[7:])
  else:self.proc.stdin.write(raw)
  self.proc.stdin.flush()
 def receive(self):
  raw=read_line(self.proc.stdout);self.responses.append(raw);return json_strict(raw)
 def request(self,method,params=None,modern=False,split=False):
  self.calls+=1;self.n+=1;row=dict(jsonrpc='2.0',id=self.n,method=method)
  if modern:params={**(params or {}),'_meta':MODERN}
  if params is not None:row['params']=params
  self.write(wire_json(row)+b'\n',split=split)
  r=self.receive();assert r['jsonrpc']=='2.0'and r['id']==self.n and (('result'in r)!=('error'in r))
  return r
 def init(self):
  r=self.request('initialize',dict(protocolVersion='2025-11-25',capabilities={},clientInfo={'name':'synthetic-process-test','version':'1'}),split=True)
  assert r['result']['protocolVersion']=='2025-11-25'
  self.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
  return r
 def call(self,c,grant,request,alias=None,modern=True):
  tool,args=c.mcp(grant,request,alias);return self.request('tools/call',dict(name=tool,arguments=args),modern=modern)
 def __exit__(self,*exc):
  if self.proc:
   if self.proc.poll()is None:
    try:self.proc.stdin.close();self.proc.wait(timeout=5)
    except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait(timeout=4)
   self.logs.extend((self.proc.stdout.read(),self.proc.stderr.read()))
