#!/usr/bin/env python3
"""Independent HTTP/MCP test CLIENTS only, not a service or live provider.
Require isolated loopback namespace and caller-specified pinned native release.
Keep actual synthetic request/response bytes in process memory, never log them.
"""
from dataclasses import dataclass
import json,os,re,select,socket,subprocess,threading,hashlib,http.client,time,struct,fcntl,stat
from pathlib import Path
from authority_oracle import *
MAX_OUTPUT=131072

def checked_exe(path,sha):
 p=Path(path).resolve(strict=True);assert re.fullmatch(r'[0-9a-f]{64}',sha)
 assert H(p.read_bytes()).hex()==sha and p.is_file();return str(p)

def isolate(outer):
 assert isinstance(outer,str) and os.readlink('/proc/self/ns/net')!=outer
 assert [x.split(':',1)[0].strip()for x in Path('/proc/net/dev').read_text().splitlines()[2:]]==['lo']
 # Set only pre-existing local loopback up inside fresh isolated namespace.
 with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
  rq=struct.pack('16sh',b'lo',0);flags=struct.unpack('16sh',fcntl.ioctl(s.fileno(),0x8913,rq)[:18])[1]
  if not flags&1:fcntl.ioctl(s.fileno(),0x8914,struct.pack('16sh',b'lo',flags|1))
 for row in Path('/proc/net/route').read_text().splitlines()[1:]:
  f=row.split();assert not f or f[0]=='lo' and f[1]!='00000000'
 os.umask(0o077)

def json_load(raw):
 def unique(pairs):
  d={}
  for k,v in pairs:assert k not in d,'duplicate response field';d[k]=v
  return d
 assert len(raw)<=MAX_OUTPUT
 return json.loads(raw,object_pairs_hook=unique)

def json_raw(v):return json.dumps(v,separators=(',',':'),ensure_ascii=True).encode('utf-8')

def read_line(f,timeout=10):
 end=time.monotonic()+timeout;b=bytearray()
 while len(b)<MAX_OUTPUT:
  wait=end-time.monotonic();assert wait>0,'native response deadline'
  assert select.select([f],[],[],wait)[0],'native response deadline';c=os.read(f.fileno(),1);assert c,'unexpected native EOF'
  if c==b'\n':return bytes(b)
  b+=c
 raise AssertionError('oversized native response')

class Process:
 def __init__(self,argv,binary_sha,outer):
  isolate(outer);assert argv and isinstance(argv[0],(str,Path));cmd=[checked_exe(argv[0],binary_sha),*map(str,argv[1:])]
  # New actual local child, fixed executable checked before launch, no shell.
  self.p=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0,start_new_session=True,env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C"})
  self.logs=[];self.responses=[];self.requests=0;self.start=time.monotonic_ns();self._err=bytearray();self._err_limit=False
  def stderr():
   while True:
    b=self.p.stderr.read(4096)
    if not b:return
    if len(self._err)+len(b)>MAX_OUTPUT:self._err_limit=True;return
    self._err+=b
  self._thread=threading.Thread(target=stderr,daemon=True);self._thread.start()
 def send(self,b):
  assert len(b)<=MAX_OUTPUT;self.p.stdin.write(b);self.p.stdin.flush()
 def recv(self):
  b=read_line(self.p.stdout);self.responses.append(b);return b
 def close(self,*,terminate=False):
  if self.p.poll() is None:
   if terminate:self.p.terminate()
   else:self.p.stdin.close()
  try:code=self.p.wait(timeout=10)
  except subprocess.TimeoutExpired:self.p.kill();self.p.wait(timeout=5);raise AssertionError('native process did not close')
  self._thread.join(timeout=2);assert not self._err_limit
  self.logs.append(bytes(self._err));self.elapsed_ns=time.monotonic_ns()-self.start
  return code
 def private_scan_blobs(self):return [*self.logs,*self.responses]

class HTTPClient(Process):
 def __init__(self,argv,binary_sha,outer,ready_pattern):
  super().__init__(argv,binary_sha,outer)
  try:
   ready=self.recv();m=re.fullmatch(ready_pattern,ready);assert m,'native did not report exact local HTTP startup'
   self.port=int(m[1]);assert 1<=self.port<=65535
  except BaseException:self.close(terminate=True);raise
 def raw(self,request,fragments=None):
  assert len(request)<=32768;self.requests+=1
  with socket.create_connection(('127.0.0.1',self.port),timeout=5)as s:
   if fragments is None:s.sendall(request)
   else:
    pos=0
    for n in fragments:assert 0<n<=len(request)-pos;s.sendall(request[pos:pos+n]);pos+=n
    s.sendall(request[pos:])
   raw=bytearray()
   # One bounded native response; a rejection may close without a response.
   while len(raw)<=MAX_OUTPUT:
    try:b=s.recv(65536)
    except (ConnectionResetError,BrokenPipeError):break
    if not b:break
    raw+=b
   assert len(raw)<=MAX_OUTPUT
  b=bytes(raw);self.responses.append(b);return b
 def request(self,method,path,*,headers=None,body=None):
  self.requests+=1;h={'Host':f'127.0.0.1:{self.port}','Connection':'close'};h.update(headers or {})
  if body is not None:h['Content-Type']='application/json'
  c=http.client.HTTPConnection('127.0.0.1',self.port,timeout=6)
  try:
   c.request(method,path,body=body,headers=h);r=c.getresponse();raw=r.read(MAX_OUTPUT+1);assert len(raw)<=MAX_OUTPUT
   self.responses.append(raw);return r.status,dict(r.getheaders()),raw
  finally:c.close()
 def call(self,call,grant_wire,request_wire):
  method,uri,body=call.http();return self.request(method,uri,headers={'X-Secret-Grant':grant_wire.hex(),'X-Secret-Request':request_wire.hex()},body=body)

class MCPClient(Process):
 META={'io.modelcontextprotocol/protocolVersion':'2026-07-28','io.modelcontextprotocol/clientCapabilities':{}}
 def __init__(self,argv,binary_sha,outer):super().__init__(argv,binary_sha,outer);self.next_id=1;self.legacy=False
 def request(self,method,params=None,*,fragment=False):
  i=self.next_id;self.next_id+=1;self.requests+=1;row={'jsonrpc':'2.0','id':i,'method':method}
  if params is not None:row['params']=params
  raw=json_raw(row)+b'\n'
  if fragment:self.send(raw[:7]);self.send(raw[7:])
  else:self.send(raw)
  out=json_load(self.recv());assert out.get('jsonrpc')=='2.0' and out.get('id')==i;return out
 def start_legacy(self):
  r=self.request('initialize',{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'isolated-v4-synthetic-qa','version':'1'}},fragment=True)
  assert r.get('result',{}).get('protocolVersion')=='2025-11-25';self.send(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n');self.legacy=True
 def start_modern(self):
  r=self.request('server/discover');assert '2026-07-28'in r.get('result',{}).get('supportedVersions',[])
 def tools(self,modern=None):
  m=(not self.legacy)if modern is None else modern;return self.request('tools/list',{'_meta':self.META}if m else None)
 def tool(self,name,args,modern=None):
  m=(not self.legacy)if modern is None else modern;p={'name':name,'arguments':args}
  if m:p['_meta']=self.META
  return self.request('tools/call',p)
 def call(self,call,grant_wire,request_wire,*,alias=None,modern=None):
  n,a=call.mcp(grant_wire,request_wire,alias=alias);return self.tool(n,a,modern)

@dataclass(frozen=True)
class Call:
 operation:int;task:bytes=Z16;peer:bytes=Z16;receipt:bytes=Z32;cursor:int=0;page:int=0;expected_version:int=0;typed:bytes=b''
 def bind(self,audience):
  kind=self.typed[8]if self.typed else 0;sc=self.typed[9]if kind==1 else 0;pd=payload_digest(self.typed)if self.typed else Z32
  return binding(audience=audience,operation=self.operation,task=self.task,peer=self.peer,receipt=self.receipt,cursor=self.cursor,page=self.page,expected_version=self.expected_version,kind=kind,requested_scopes=sc,payload_digest=pd)
 def http(self):
  t=self.task.hex();p=self.peer.hex();rec=self.receipt.hex();ty=self.typed.hex();op=self.operation
  if op in(LIST_TASKS,LIST_AGENTS):return 'GET',f'/v1/{"assignments"if op==LIST_TASKS else"agents"}?cursor={self.cursor}&page={self.page}',None
  if op==READ_TASK:return 'GET',f'/v1/assignments/{t}',None
  if op==READ_RECEIPT:return 'GET',f'/v1/receipts/{rec}?task={t}',None
  if op==CREATE_TASK:return 'POST','/v1/assignments',json_raw(dict(task=t,peer=p,payload=ty))
  assert op==TRANSITION;return 'POST',f'/v1/assignments/{t}/events',json_raw(dict(peer=p,expectedVersion=self.expected_version,payload=ty))
 def mcp(self,g,r,alias=None):
  t=self.task.hex();p=self.peer.hex();op=self.operation;a={'grant':g.hex(),'request':r.hex()}
  if op in(LIST_TASKS,LIST_AGENTS):name='list_tasks'if op==LIST_TASKS else'list_agents';a.update(cursor=self.cursor,page=self.page)
  elif op==READ_TASK:name='read_task';a.update(task=t)
  elif op==READ_RECEIPT:name='read_receipt';a.update(task=t,receipt=self.receipt.hex())
  elif op==CREATE_TASK:name='create_task';a.update(task=t,peer=p,payload=self.typed.hex())
  else:
   assert op==TRANSITION;name=alias or'transition_task';assert name in('transition_task','accept_task','submit_result');a.update(task=t,peer=p,expectedVersion=self.expected_version,payload=self.typed.hex())
  return 'secret.'+name,a

# Read-only public status/auth refusal physical comparison; do not put private
# inventory hashes or actual filenames into a published receipt.
def inventory(root):
 r=Path(root);assert r.is_dir() and not r.is_symlink();out={}
 for p in [r,*sorted(r.rglob('*'))]:
  st=p.lstat();row=[st.st_mode,st.st_uid,st.st_gid,st.st_dev,st.st_ino,st.st_nlink,st.st_size,st.st_mtime_ns]
  if stat.S_ISREG(st.st_mode):
   assert st.st_size<=8*1024*1024
   fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
   with os.fdopen(fd,'rb')as f:
    now=os.fstat(f.fileno());assert (now.st_dev,now.st_ino)==(st.st_dev,st.st_ino);row.append(H(f.read(8*1024*1024+1)).hex())
  elif stat.S_ISLNK(st.st_mode):row.append(H(os.readlink(p).encode()).hex())
  else:assert stat.S_ISDIR(st.st_mode)
  out[str(p.relative_to(r))]=row;assert len(out)<=256
 return out
