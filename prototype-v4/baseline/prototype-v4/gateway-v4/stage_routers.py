#!/usr/bin/env python3
"""Exact current-main existing transport stage; additive private task dispatch.
Original readiness HTTP route, MCP framing/negotiation and status remain.
Only explicit gateway mode can return an untrusted ParsedCall for backend auth.
"""
import argparse,hashlib,json,re
from pathlib import Path
HERE=Path(__file__).resolve().parent
BASE="c912cdf5cba37bb68d40e61d6af612155df3f1f2"
PR3="a72c243219fbddede6821f17906a72f6a857fb2d"
PINS={
 "http.blood.reference":("2f3c77825963a9d70c2d86faa6f1797af9ee3d3e","6ce282a048f85bef2b4ef3a56ba39684cc992d961b286de8f02dae80497c41f8"),
 "http-package.blood.reference":("6220162b1cb5085a94ce8cc8d62d215ed998fbb0","ed6c4397147ad904f16861e5a629b314f04b3622d81a132f4ad5bb31fdb5bd50"),
 "http-tests.blood.reference":("1b9b021d86d8706f755abe35c2961acb51a304fd","6573fba8c1ae54884bc0026c15fba2e2acead032f0ad7eb14ff9bbd95620c1e8"),
 "verify_http.py.reference":("3d42b28b45349614089e98f74662e8242269b0da","ea26de06cf6fbde57cc5b1552ccb5bdf446328eb88931dd5430287332a6c5b22"),
 "mcp.blood.reference":("82585514735f146d1e35f7ec0a008ac78ee25740","39e43613844bb44d719b50ace92af96f22dd41187e829e94519d1f499403343d"),
 "mcp-package.blood.reference":("b68c44967c01a6f6c7771de56a44e2d42b96d28c","2dd75513297be67217b0e03d5fad17e806b79a53c43723be2ab199ae5e2bfa42"),
 "mcp-tests.blood.reference":("a7a640b774d35f9bbe603b1624e7f78aadefcce7","0db7e6f3c5ffc79d93acb01df715e4b062a8c965bfd48adecd78020fef81e172"),
 "verify_stdio.py.reference":("5a7e8f614989fc86e0280efc795641303e541775","7a24af49908e01d3ebaaf3a43aab83420db38804c0813c78147830a18965849f"),
}
sha=lambda b:hashlib.sha256(b).hexdigest()
git=lambda b:hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def load():
 out={}
 for name,(g,h)in PINS.items():
  b=(HERE/name).read_bytes();assert sha(b)==h and git(b)==g,name;out[name]=b.decode()
 return out
def rep(s,a,b):
 assert s.count(a)==1,(a,s.count(a));return s.replace(a,b,1)
def decode_const(s,name):
 m=re.search(r'priv const '+name+r':str=("(?:\\.|[^"])*")',s);assert m
 return json.loads(json.loads(m[1]))
def literal(doc):return json.dumps(json.dumps(doc,separators=(",",":")))
def tool_list(s):
 doc=decode_const(s,"TOOL_LIST")
 hexp=lambda n:dict(type="string",pattern="^[0-9a-f]{"+str(n)+"}$",minLength=n,maxLength=n)
 props=dict(grant=hexp(608),request=hexp(586),task=hexp(32),peer=hexp(32),receipt=hexp(64),
  cursor=dict(type="integer",minimum=0),page=dict(type="integer",minimum=1,maximum=64),expectedVersion=dict(type="integer",minimum=1),payload=dict(type="string",pattern="^[0-9a-f]+$",minLength=2,maxLength=8704))
 specs=[
  ("list_tasks","List authorized local synthetic task metadata",["cursor","page"],True),
  ("list_agents","List scoped local enrolled identity metadata",["cursor","page"],True),
  ("read_task","Read one authorized local synthetic task",["task"],True),
  ("read_receipt","Read an authorized task receipt notice commitment only; never a verified receipt/anchor",["task","receipt"],True),
  ("create_task","Create an authorized local synthetic typed task offer",["task","peer","payload"],False),
  ("transition_task","Apply one authorized typed lifecycle transition",["task","peer","expectedVersion","payload"],False),
  ("accept_task","Apply the exact authenticated Accept payload",["task","peer","expectedVersion","payload"],False),
  ("submit_result","Apply the exact authenticated Result payload",["task","peer","expectedVersion","payload"],False)]
 for name,desc,args,ro in specs:
  fields=["grant","request"]+args
  doc["tools"].append(dict(name="secret."+name,description=desc+"; requires fresh signed scoped request.",inputSchema=dict(type="object",properties={x:props[x]for x in fields},required=fields,additionalProperties=False),annotations=dict(readOnlyHint=ro,destructiveHint=not ro,openWorldHint=False)))
 return doc
MCP_HELPERS=r'''
pub struct PendingCall{priv call:secret.gateway_transport.ParsedCall,priv id:str,priv modern:bool}
pub struct GatewayFrame{pub reply:Option<str>,pub pending:Option<PendingCall>}
pub fn pending_call(p:PendingCall)->secret.gateway_transport.ParsedCall{p.call.clone()}
priv fn pending_fields(p:std.json.Value,modern:bool)->bool{
 if !p.is_object()||!unique(p)||p.len()!=(if modern{3u64}else{2u64}){return false}
 if field(p,"name").is_none()||field(p,"arguments").is_none(){return false}
 if modern{return field(p,"_meta").is_some()};true
}
priv fn task_pending(p:std.json.Value,id:str,modern:bool)->Option<PendingCall>{
 if !pending_fields(p,modern){return .None}
 let .Some(name)=string_field(p,"name")else{return .None}
 let .Some(args)=field(p,"arguments")else{return .None}
 let .Ok(call)=secret.gateway_transport.parse_mcp(name,args)else{return .None}
 .Some(PendingCall{call:call,id:id.clone(),modern:modern})
}
// This function emits a refusal only. An authenticated backend produces a
// successful typed reply through the real dispatch loop; a parse never does.
pub fn gateway_refused(p:PendingCall)->str{err(p.id,-32003,"Local task authorization or execution refused")}
priv fn gateway_success(p:PendingCall,body:str)->str{
 let content=std.json.encode(body)
 if p.modern{return modern_result(p.id,",\"content\":[{\"type\":\"text\",\"text\":$content}],\"isError\":false")}
 ok(p.id,"{\"content\":[{\"type\":\"text\",\"text\":$content}],\"isError\":false}")
}
'''
HTTP_HELPERS=r'''
// Task body framing is additive to the original static/readiness route.
pub fn gateway_header_end(raw:[u8])->Option<u64>{
 if raw.len()<4{return .None}
 for i in 0..raw.len()-3{if raw[i]==13&&raw[i+1]==10&&raw[i+2]==13&&raw[i+3]==10{return .Some(i+4)}}
 .None
}
pub fn gateway_header_candidate(header:str)->bool{
 let lines=header.split("\r\n");if lines.len()==0{return false}
 let first=lines[0].split(" ");first.len()==3&&secret.gateway_transport.http_candidate(first[1])
}
pub fn gateway_dispatch_frame(raw:[u8],port:u16)->Result<secret.gateway_transport.ParsedCall,secret.gateway_transport.Error>{
 if raw.len()>secret.gateway_transport.MAX_HEADER+secret.gateway_transport.MAX_BODY{return .Err(.Bounds)}
 let .Some(n)=gateway_header_end(raw)else{return .Err(.Malformed)}
 if n>secret.gateway_transport.MAX_HEADER{return .Err(.Bounds)}
 let b=std.bytes.Bytes.new();b.push_bytes(raw[0..n])
 let header:Option<str>=try{.Some(b.to_str_ascii()?)}catch{std.Malformed{..}=>.None}
 let .Some(h)=header else{return .Err(.Malformed)}
 let p=secret.gateway_transport.task_head(h,port)?
 secret.gateway_transport.http_call(p,raw[n..raw.len()])
}
'''
# Raw helper strings preserve literal Blood JSON/CRLF escape sequences.
def mcp(s):
 tools=tool_list(s);dis=decode_const(s,"DISCOVER")
 dis["instructions"]="Local synthetic scoped task gateway; no provider connection, message delivery, settlement or confirmed anchor. Signed requests only."
 extra="\npriv const GATEWAY_TOOLS:str="+literal(tools)+"\npriv const GATEWAY_DISCOVER:str="+literal(dis)+"\n"+MCP_HELPERS
 s=rep(s,'priv fn field(v:std.json.Value,k:str)->Option<std.json.Value>{',extra+'\npriv fn field(v:std.json.Value,k:str)->Option<std.json.Value>{')
 s=rep(s,"priv fn modern(method:str,id:str,p:std.json.Value,meta:std.json.Value)->str{","priv fn modern(method:str,id:str,p:std.json.Value,meta:std.json.Value,gateway:bool,mut pending:Option<PendingCall>)->str{")
 s=rep(s,"std.json.Value.parse(TOOL_LIST)?","std.json.Value.parse(if gateway{GATEWAY_TOOLS}else{TOOL_LIST})?")
 old='  if string_field(p,"name")!=.Some("secret.status"){return err(id,-32602,"Unknown or disabled tool")}\n  if field(p,"requestState").is_some()||field(p,"inputResponses").is_some(){return err(id,-32602,"No pending input or state")}'
 new='''  if string_field(p,"name")!=.Some("secret.status"){
   if !gateway{return err(id,-32602,"Unknown or disabled tool")}
   if field(p,"requestState").is_some()||field(p,"inputResponses").is_some(){return err(id,-32602,"No pending input or state")}
   let .Some(call)=task_pending(p,id,true)else{return err(id,-32602,"Invalid local task call")}
   pending=.Some(call);return ""
  }
  if field(p,"requestState").is_some()||field(p,"inputResponses").is_some(){return err(id,-32602,"No pending input or state")}'''
 s=rep(s,old,new)
 s=rep(s,"pub fn dispatch(raw:[u8],mut stage:u8)->Option<str>{","priv fn dispatch_inner(raw:[u8],mut stage:u8,gateway:bool,mut pending:Option<PendingCall>)->Option<str>{")
 s=rep(s,"return .Some(ok(id_text,DISCOVER))","return .Some(ok(id_text,if gateway{GATEWAY_DISCOVER}else{DISCOVER}))")
 s=rep(s,"return .Some(modern(method,id_text,p,meta))","let response=modern(method,id_text,p,meta,gateway,mut pending);if pending.is_some(){if req.len()!=4{pending=.None;return .Some(err(id_text,-32600,\"Invalid task frame\"))};return .None};return .Some(response)")
 s=rep(s,"return .Some(ok(id_text,TOOL_LIST))","return .Some(ok(id_text,if gateway{GATEWAY_TOOLS}else{TOOL_LIST}))")
 old='  if !p.is_object()||!unique(p)||string_field(p,"name")!=.Some("secret.status"){return .Some(err(id_text,-32602,"Unknown or disabled tool"))}'
 new='''  if !p.is_object()||!unique(p){return .Some(err(id_text,-32602,"Unknown or disabled tool"))}
  if string_field(p,"name")!=.Some("secret.status"){
   if !gateway{return .Some(err(id_text,-32602,"Unknown or disabled tool"))}
   if req.len()!=4{return .Some(err(id_text,-32600,"Invalid task frame"))}
   let .Some(call)=task_pending(p,id_text,false)else{return .Some(err(id_text,-32602,"Invalid local task call"))}
   pending=.Some(call);return .None
  }'''
 s=rep(s,old,new)
 wrappers='''pub fn dispatch(raw:[u8],mut stage:u8)->Option<str>{
 let pending:Option<PendingCall>=.None;dispatch_inner(raw,mut stage,false,mut pending)
}
pub fn dispatch_gateway(raw:[u8],mut stage:u8)->GatewayFrame{
 let pending:Option<PendingCall>=.None;let response=dispatch_inner(raw,mut stage,true,mut pending)
 GatewayFrame{reply:response,pending:pending}
}
'''
 return rep(s,"priv fn serve()->u8 needs{std.sys.Stdio}{",wrappers+"priv fn serve()->u8 needs{std.sys.Stdio}{")
def http(s):return s+"\n"+HTTP_HELPERS+"\n"
def pure(raw):
 wp="Dep{name:\"secret_gateway_transport_v4\",allow_ffi:true},Dep{name:\"secret_gateway_authority_v4\",allow_ffi:true}"
 mp=rep(raw["mcp-package.blood.reference"],"deps:[]","deps:["+wp+"]")
 hp=rep(raw["http-package.blood.reference"],"deps:[","deps:["+wp+",")
 hp=rep(hp,'Dep{name:"secret_mcp",caps:[.Stdio]}','Dep{name:"secret_mcp",caps:[.Stdio],allow_ffi:true}')
 return {"mcp/mcp.blood":mcp(raw["mcp.blood.reference"]),"mcp/package.blood":mp,"mcp/tests.blood":raw["mcp-tests.blood.reference"],"mcp/gateway_tests.blood":(HERE/"mcp-gateway-tests.blood.entry").read_text(),"mcp/verify_stdio.py":raw["verify_stdio.py.reference"],"http/http.blood":http(raw["http.blood.reference"]),"http/package.blood":hp,"http/tests.blood":raw["http-tests.blood.reference"],"http/gateway_tests.blood":(HERE/"http-gateway-tests.blood.entry").read_text(),"http/verify_http.py":raw["verify_http.py.reference"]}

# Native runner wiring deliberately uses ONE supplied backend for both original
# transport loops. The backend itself owns verified provision/time/registry,
# locked challenge consumption and durable state, not this source transform.
EFFECTS="secret.durable.Posix,secret.crypto.Sodium,secret.clock.ClockSource"
PROVIDERS="std.sys.Host,secret.durable.Posix,secret.crypto.Sodium,secret.clock.ClockSource"
GATEWAY_STATUS=dict(project="Secret",protocolCore="Blood",mode="local-gateway-synthetic",
 taskGatewayConfigured=True,messageDelivery=False,authenticatedAgents=False,
 kaspaAnchor="unconfirmed",settlementEnabled=False)
def native(files,backend_package="secret_gateway_backend_v4",backend_fn="secret.gateway_backend.execute"):
 assert re.fullmatch(r"[a-z][a-z0-9_]+",backend_package)
 assert re.fullmatch(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+",backend_fn)
 files=dict(files)
 mp=files["mcp/package.blood"];hp=files["http/package.blood"]
 deps='Dep{name:"'+backend_package+'",allow_ffi:true},Dep{name:"secret_crypto",allow_ffi:true},Dep{name:"secret_clock",allow_ffi:true},Dep{name:"secret_durable",allow_ffi:true},'
 mp=rep(mp,"caps:[.Stdio]","caps:[.Stdio,.Env,.Clock]")
 mp=rep(mp,"deps:[","deps:["+deps)
 hp=rep(hp,"caps:[.Fs,.Env,.Net,.Stdio]","caps:[.Fs,.Env,.Net,.Stdio,.Clock]")
 hp=rep(hp,"deps:[","deps:["+deps)
 hp=rep(hp,'Dep{name:"secret_mcp",caps:[.Stdio],allow_ffi:true}','Dep{name:"secret_mcp",caps:[.Stdio,.Env,.Clock],allow_ffi:true}')
 files["mcp/package.blood"]=mp;files["http/package.blood"]=hp
 s=files["mcp/mcp.blood"]
 s=rep(s,"pub fn status_json()->str{STATUS}","pub fn status_json()->str{STATUS}\npriv const GATEWAY_STATUS:str="+literal(GATEWAY_STATUS)+"\npub fn gateway_status_json()->str{GATEWAY_STATUS}")
 assert s.count("let content=std.json.encode(STATUS)")==2
 s=s.replace("let content=std.json.encode(STATUS)","let content=std.json.encode(if gateway{GATEWAY_STATUS}else{STATUS})")
 s=rep(s,"priv fn serve()->u8 needs{std.sys.Stdio}{","priv fn serve(root:Option<str>)->u8 needs{std.sys.Stdio,"+EFFECTS+"}{")
 old='if line.len()!=0{if dispatch(line.view_of(),mut stage) is .Some(response){std.sys.Stdio.write_out(std.bytes.of_str("$response\\n"))?}}'
 # The original raw file uses a single Blood backslash escape.
 old=old.replace('\\\\n','\\n')
 native_loop=r'''if line.len()!=0{
      if root is .Some(local){
       let f=dispatch_gateway(line.view_of(),mut stage)
       if f.pending is .Some(p){
        let res=BACKEND(local,pending_call(p));let response=match res{.Ok(body)=>{if body.len()>65536{gateway_refused(p)}else{gateway_success(p,body)}},.Err(_)=>gateway_refused(p)}
        std.sys.Stdio.write_out(std.bytes.of_str("$response\n"))?
       }else if f.reply is .Some(response){std.sys.Stdio.write_out(std.bytes.of_str("$response\n"))?}
      }else if dispatch(line.view_of(),mut stage) is .Some(response){std.sys.Stdio.write_out(std.bytes.of_str("$response\n"))?}
     }'''.replace("BACKEND",backend_fn)
 s=rep(s,old,native_loop)
 s=rep(s,"pub fn main()->u8{provide {std.sys.Host}{serve()}}","""pub fn main()->u8{provide {"""+PROVIDERS+"""}{
 let f=std.sys.Env.arg(0)
 if f.is_none(){return serve(.None)}
 if f!=.Some("--local-gateway"){return 2}
 let .Some(root)=std.sys.Env.arg(1)else{return 2}
 if std.sys.Env.arg(2).is_some(){return 2};serve(.Some(root))
}}""")
 files["mcp/mcp.blood"]=s
 s=files["http/http.blood"]
 start=s.index("priv fn serve_one(");end=s.index("priv fn run(",start)
 assert s[start:end].count("match result{")==1
 # Preserve exact original static route result arms and send functions.
 orig=s[start:end];matchpart=orig[orig.index(" match result{"):]
 matchpart=rep(matchpart,'std.bytes.of_str(secret.mcp.status_json())','std.bytes.of_str(if gateway_root.is_some(){secret.mcp.gateway_status_json()}else{secret.mcp.status_json()})')
 new=r'''priv fn send_task_error(fd:std.os.Fd,e:secret.gateway_transport.Error) needs{std.sys.Net} fails{std.sys.IoError}{
 let code=match e{.Forbidden=>"403 Forbidden",.Disabled=>"404 Not Found",_=>"400 Bad Request"}
 send(fd,code,"text/plain",std.bytes.of_str("Refused"))?
}
priv fn serve_one(move fd:std.os.Fd,port:u16,a:Assets,gateway_root:Option<str>) needs{std.sys.Net,std.sys.Poll,EFFECTS} fails{std.sys.IoError}{
 defer std.sys.Net.close_quiet(move fd)
 let data=std.bytes.Bytes.new()
 let result:Route=.BadRequest
 let cap=if gateway_root.is_some(){secret.gateway_transport.MAX_HEADER+secret.gateway_transport.MAX_BODY}else{MAX_HEADER}
 for _ in 0..16{
  if !wait_read(fd,1000000000)?{break}
  if data.len()>=cap{break}
  let n=std.sys.Net.recv_upto(fd,mut data,cap-data.len())?
  if n==0{break}
  let header_end=gateway_header_end(data.view_of())
  if header_end is .Some(end){
   if end>MAX_HEADER{break}
   let head=std.bytes.Bytes.new();head.push_bytes(data.view_of()[0..end])
   let raw=try head.to_str_ascii()
   if raw is .Ok(text){
    if gateway_root is .Some(local){
     if gateway_header_candidate(text){
      let parsed=secret.gateway_transport.task_head(text,port)
      if parsed is .Err(e){send_task_error(fd,e)?;return}
      let .Ok(h)=parsed else{return}
      let total=end+secret.gateway_transport.http_length(h)
      if data.len()>total{send(fd,"400 Bad Request","text/plain",std.bytes.of_str("Refused"))?;return}
      for _ in 0..16{
       if data.len()==total{break}
       if !wait_read(fd,1000000000)?{break}
       let received=std.sys.Net.recv_upto(fd,mut data,total-data.len())?
       if received==0{break}
      }
      if data.len()!=total{send(fd,"400 Bad Request","text/plain",std.bytes.of_str("Refused"))?;return}
      let call=gateway_dispatch_frame(data.view_of(),port)
      if call is .Err(e){send_task_error(fd,e)?;return}
      let .Ok(c)=call else{return}
      let reply=BACKEND(local,c)
      match reply{
       .Ok(body)=>{if body.len()<=65536{send(fd,"200 OK","application/json",std.bytes.of_str(body))?}else{send(fd,"500 Internal Server Error","text/plain",std.bytes.of_str("Response unavailable"))?}},
       .Err(_)=>{send(fd,"403 Forbidden","text/plain",std.bytes.of_str("Refused"))?}
      };return
     }
    }
    if data.len()!=end{break};result=route(text,port);break
   }else{break}
  }else if data.len()>=MAX_HEADER{break}
 }
'''
 new=new.replace("EFFECTS",EFFECTS).replace("BACKEND",backend_fn)
 s=s[:start]+new+matchpart+s[end:]
 s=rep(s,"priv fn run(root:str)->u8 needs{std.sys.Fs,std.sys.Net,std.sys.Poll,std.sys.Stdio}{","priv fn run(root:str,gateway_root:Option<str>)->u8 needs{std.sys.Fs,std.sys.Net,std.sys.Poll,std.sys.Stdio,"+EFFECTS+"}{")
 s=rep(s,r'std.sys.Stdio.write_out(std.bytes.of_str("SECRET_LOCAL_READY http://127.0.0.1:$port\n"))?', r'''let marker=if gateway_root.is_some(){"SECRET_LOCAL_GATEWAY"}else{"SECRET_LOCAL_READY"}
  std.sys.Stdio.write_out(std.bytes.of_str("$marker http://127.0.0.1:$port\n"))?''')
 s=rep(s,"serve_one(move client,port,a)?","serve_one(move client,port,a,gateway_root)?")
 old='''pub fn main()->u8{
 provide{std.sys.Host}{
  if std.sys.Env.arg(0)!=.Some("--local-readiness"){return 2}
  let .Some(root)=std.sys.Env.arg(1) else{return 2}
  if std.sys.Env.arg(2).is_some(){return 2}
  run(root)
 }
}'''
 entry='''pub fn main()->u8{
 provide{'''+PROVIDERS+'''}{
  let flag=std.sys.Env.arg(0)
  let .Some(root)=std.sys.Env.arg(1)else{return 2}
  if flag==.Some("--local-readiness"){if std.sys.Env.arg(2).is_some(){return 2};return run(root,.None)}
  if flag!=.Some("--local-gateway"){return 2}
  let .Some(local)=std.sys.Env.arg(2)else{return 2}
  if std.sys.Env.arg(3).is_some(){return 2};run(root,.Some(local))
 }
}'''
 s=rep(s,old,entry);files["http/http.blood"]=s
 return files

def stage(root,files,out):
 assert root.is_dir() and not root.is_symlink() and not out.exists()
 for folder in ("mcp","http"):
  d=root/folder;assert not d.exists();d.mkdir()
 for p,s in files.items():(root/p).write_text(s)
 result=dict(scope="source-only staged existing transport router extension; no backend invoked, no caller authorization inferred from parse",main=BASE,reviewedPr3=PR3,original={p:dict(blob=g,sha256=h)for p,(g,h)in PINS.items()},transformed={p:sha(s.encode())for p,s in files.items()})
 out.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
 print("Staged exact existing MCP negotiation/dispatch and HTTP readiness/frame extension",sha(out.read_bytes()))
def upgrade(root,before,after,out):
 # Exact previously staged pure source, no unreviewed modification or
 # partial replacement. Only 4 router code/manifest files may differ.
 assert root.is_dir()and not root.is_symlink()and not out.exists()
 for p,s in before.items():assert (root/p).is_file()and (root/p).read_bytes()==s.encode(),p
 edited={p for p in before if before[p]!=after[p]}
 assert edited=={"http/http.blood","http/package.blood","mcp/mcp.blood","mcp/package.blood"}
 for p in sorted(edited):(root/p).write_text(after[p])
 result=dict(scope="exact pure-stage to native runner source upgrade; existing transport loops, one backend",main=BASE,reviewedPr3=PR3,
  before={p:sha(s.encode())for p,s in before.items()},after={p:sha(s.encode())for p,s in after.items()},changed=sorted(edited),nativeInvoked=False)
 out.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
 print("Upgraded existing pure-stage routers to native shared backend entry",sha(out.read_bytes()))
if __name__=="__main__":
 q=argparse.ArgumentParser();q.add_argument("--stage",type=Path);q.add_argument("--ledger",type=Path);q.add_argument("--native-backend",action="store_true");q.add_argument("--upgrade-native",action="store_true");q.add_argument("--backend-package",default="secret_gateway_backend_v4");q.add_argument("--backend-fn",default="secret.gateway_backend.execute");a=q.parse_args()
 before=pure(load());f=before
 if a.native_backend or a.upgrade_native:f=native(f,a.backend_package,a.backend_fn)
 if a.upgrade_native:assert a.stage and a.ledger;upgrade(a.stage,before,f,a.ledger)
 elif a.stage:assert a.ledger;stage(a.stage,f,a.ledger)
 else:print(json.dumps({p:sha(s.encode())for p,s in f.items()},sort_keys=True))
