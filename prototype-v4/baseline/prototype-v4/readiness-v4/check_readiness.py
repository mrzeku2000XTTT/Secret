#!/usr/bin/env python3
"""Regression-only test for default/public Secret readiness. Both original pinned
main drivers run unchanged; additive controls use synthetic inert fixture only.
No provider, real key, funding, task effects, external network or live root.
"""
from pathlib import Path
import hashlib,http.client,json,os,re,select,socket,stat,subprocess,sys,tempfile
PINS={
"gateway-http-final":"c5a52ddcdfa07980a61f66aecf68ca9d3a9b6fd508607220ece5e8b356f2cb09",
"gateway-mcp-final":"6e8f3976844ec58641d65391a9ca708f973bcd0311d3ab074e6d02ada1df0f65"}
BLOB={
"http/verify_http.py":"3d42b28b45349614089e98f74662e8242269b0da",
"mcp/verify_stdio.py":"5a7e8f614989fc86e0280efc795641303e541775",
"ui/index.html":"23f3e56258963be7f3dbc27403db4483bbc4d796",
"ui/styles.css":"48c843041cf2b3eb58454fcd82b99e44302e74ea",
"ui/app.js":"9b507e17901375e5c485ae1229e56d196f584400",
"ui/assets/secret-logo.png":"4d5954b35907396c2337d0226c504acee48a0296"}
MAIN="c912cdf5cba37bb68d40e61d6af612155df3f1f2"
STATUS={"project":"Secret","protocolCore":"Blood","mode":"local-readiness","messageDelivery":False,"authenticatedAgents":False,"kaspaAnchor":"unconfirmed","settlementEnabled":False}
H=lambda raw:hashlib.sha256(raw).hexdigest()
G=lambda raw:hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
meta={"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}
base=Path(sys.argv[1]).resolve(strict=True);outer=sys.argv[2]
assert os.readlink('/proc/self/ns/net')!=outer
assert [r.split(":",1)[0].strip()for r in Path('/proc/net/dev').read_text().splitlines()[2:]]==['lo']
for line in Path('/proc/net/route').read_text().splitlines()[1:]:
 row=line.split();assert not row or(row[0]=='lo' and row[1]!='00000000')
for line in Path('/proc/net/ipv6_route').read_text().splitlines():
 row=line.split();assert not row or row[-1]=='lo'
def check_pins():
 for n,h in PINS.items():assert H((base/n).read_bytes())==h,n
 for n,h in BLOB.items():assert G((base/n).read_bytes())==h,n
check_pins()
env=os.environ.copy();env["PYTHONDONTWRITEBYTECODE"]="1"
def run(name,args,expected):
 p=subprocess.run([sys.executable,str(base/name),*map(str,args)],cwd=base,env=env,capture_output=True,text=True,timeout=90)
 assert p.returncode==0, p.stderr
 assert re.fullmatch(expected,p.stdout.strip()),p.stdout
 return p.stdout.strip()
http_original=run("http/verify_http.py",[base/"gateway-http-final",base/"ui",outer],r'PASS 19 actual localhost HTTP checks \(native Blood, no private service\)')
mcp_original=run("mcp/verify_stdio.py",[base/"gateway-mcp-final"],r'PASS 31 actual subprocess protocol checks \(dual-era MCP; status only\)')
results=[]
def ck(label,condition):
 assert condition,label;results.append(label)
def read_line(stream):
 data=bytearray()
 while len(data)<65536:
  ready,_,_=select.select([stream],[],[],5);assert ready,"readiness timeout"
  b=os.read(stream.fileno(),1);assert b
  if b==b"\n":return bytes(data)
  data+=b
 raise AssertionError("readiness frame too large")
def inventory(root):
 out={}
 for p in sorted(root.rglob("*")):
  st=p.lstat();assert not stat.S_ISLNK(st.st_mode)
  mode=stat.S_IMODE(st.st_mode)
  out[str(p.relative_to(root))]=("d",mode,st.st_mtime_ns)if p.is_dir()else("f",mode,st.st_mtime_ns,H(p.read_bytes()))
 return out
with tempfile.TemporaryDirectory(prefix="secret-ivy004-readiness-")as tmp:
 r=Path(tmp);r.chmod(0o700)
 (r/"gateway.ledger").write_bytes(b"readiness independent inert sentinel, not gateway state")
 (r/"gateway.ledger").chmod(0o600)
 before=inventory(r);ui_before=inventory(base/"ui")
 # Old readiness entrypoint is passed the actual pinned original UI directory,
 # not a private gateway path. All requests are status-only or denied.
 p=subprocess.Popen([str(base/"gateway-http-final"),"--local-readiness",str(base/"ui")],cwd=r,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
 try:
  port=int(re.fullmatch(rb'SECRET_LOCAL_READY http://127\.0\.0\.1:(\d+)',read_line(p.stdout))[1])
  def get(path,method="GET",body=None,headers=None):
   q=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
   try:q.request(method,path,body,headers or {});a=q.getresponse();return a.status,a.read()
   finally:q.close()
  ck("http-still-exact-status",get("/v1/status")[0]==200 and json.loads(get("/v1/status")[1])==STATUS)
  for n,(method,path,body)in enumerate([
   ("POST","/v1/assignments",b"{"),
   ("GET","/v1/assignments?cursor=0&page=1",None),
   ("POST","/v1/assignments/not-a-task/events",b'{}'),
   ("GET","/v1/receipts/not-a-receipt?task=x",None),
   ("GET","/v1/agents?cursor=0&page=1",None),
   ("GET","/v1/challenge",None)]):
   status,data=get(path,method,body)
   ck(f"http-readiness-disabled-task-route-{n+1}",status in (400,403,404,405,409,413)and b'"ok":true'not in data)
  ck("http-post-refusal-status-unmodified",json.loads(get("/v1/status")[1])==STATUS)
 finally:
  p.terminate();p.wait(timeout=5)
 ck("http-no-inert-or-ui-mutation",inventory(r)==before and inventory(base/"ui")==ui_before)
 p=subprocess.Popen([str(base/"gateway-mcp-final")],cwd=r,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
 def req(n,method,params=None):
  a={"jsonrpc":"2.0","id":n,"method":method}
  if params is not None:a["params"]=params
  p.stdin.write((json.dumps(a,separators=(",",":"))+"\n").encode());p.stdin.flush()
  response=json.loads(read_line(p.stdout));assert response.get("id")==n;return response
 try:
  z=req(1,"initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"readiness-regression","version":"1"}})
  ck("mcp-default-legacy-init","result"in z)
  p.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n');p.stdin.flush()
  for mod in (False,True):
   phase="modern"if mod else"legacy";common={"_meta":meta}if mod else{}
   z=req(201,"tools/list",common or None)
   ck(f"mcp-{phase}-only-public-status",[i["name"]for i in z["result"]["tools"]]==["secret.status"])
   for n,name in enumerate(["secret.create_task","secret.transition_task","secret.list_tasks","secret.list_agents","secret.read_receipt","secret.challenge"],202):
    z=req(n,"tools/call",{**common,"name":name,"arguments":{"syntheticMalformed":True}})
    ck(f"mcp-{phase}-disabled-task-{name.split('.')[-1]}",z.get("error",{}).get("code")in(-32602,-32601,-32003))
   z=req(220,"tools/call",{**common,"name":"secret.status","arguments":{}})
   ck(f"mcp-{phase}-status-unchanged",json.loads(z["result"]["content"][0]["text"])==STATUS)
  p.stdin.close();ck("mcp-default-exit-clean",p.wait(timeout=5)==0 and p.stdout.read()==b"")
 finally:
  if p.poll()is None:p.terminate();p.wait(timeout=5)
 ck("mcp-no-inert-or-ui-mutation",inventory(r)==before and inventory(base/"ui")==ui_before)
check_pins()
result={"scope":"unmodified upstream original readiness tests against final actual native binaries; supplemental readiness disabled routes and inert cwd + original UI physically unchanged; not gateway task-effect tests","main":MAIN,"binaries":PINS,"upstreamBlobs":BLOB,"originalReceipts":[http_original,mcp_original],"originalChecks":50,"supplementalChecks":len(results),"checks":results,"isolatedNetwork":"loopback-only new Linux namespace, no external interfaces/default routes","mainUiUnchanged":True,"inertFixtureUnchanged":True}
print(json.dumps(result,sort_keys=True,indent=2))
