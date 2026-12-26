"""Independent byte-level local subprocess test. No MCP provider, keys, network or task data."""
import json, os, select, subprocess, sys
from pathlib import Path
binary=Path(sys.argv[1]).resolve()
p=subprocess.Popen([str(binary)], stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
checks=0
def send(raw):
    p.stdin.write(raw);p.stdin.flush()
def receive():
    buf=bytearray()
    while len(buf)<65536:
        ready,_,_=select.select([p.stdout],[],[],5)
        assert ready,"server failed to answer interactive request"
        b=os.read(p.stdout.fileno(),1)
        assert b,"unexpected EOF"
        if b==b"\n":return json.loads(buf)
        buf+=b
    raise AssertionError("response too big")
def req(m,i,params=None,split=False):
    row={"jsonrpc":"2.0","id":i,"method":m}
    if params is not None:row["params"]=params
    wire=(json.dumps(row,separators=(",",":"))+"\n").encode()
    if split:send(wire[:7]);send(wire[7:])
    else:send(wire)
    r=receive()
    assert r["jsonrpc"]=="2.0" and r["id"]==i
    return r
def expect(cond):
    global checks
    assert cond
    checks+=1
expect(req("tools/list",1)["error"]["code"]==-32602)
expect(req("ping",10)["error"]["code"]==-32602)
r=req("server/discover",2)["result"]
expect(r["supportedVersions"]==["2026-07-28","2025-11-25"])
expect(r["resultType"]=="complete" and r["ttlMs"]==0 and r["cacheScope"]=="private")
meta={"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}
r=req("tools/list",20,{"_meta":meta})["result"]
expect(r["tools"][0]["name"]=="secret.status" and r["ttlMs"]==0 and r["cacheScope"]=="private")
r=req("tools/call",21,{"_meta":meta,"name":"secret.status","arguments":{}})["result"]
expect(r["resultType"]=="complete" and json.loads(r["content"][0]["text"])["messageDelivery"] is False)
expect(req("tools/list",22,{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}})["error"]["code"]==-32602)
expect(req("tools/list",23,{"_meta":{"io.modelcontextprotocol/clientCapabilities":{}}})["error"]["code"]==-32602)
r=req("tools/list",24,{"_meta":{**meta,"io.modelcontextprotocol/protocolVersion":"1900-01-01"}})["error"]
expect(r["code"]==-32022 and r["data"]["requested"]=="1900-01-01" and "2026-07-28" in r["data"]["supported"])
expect(req("tools/call",25,{"_meta":meta,"name":"secret.submit_result","arguments":{}})["error"]["code"]==-32602)
expect(req("tools/call",26,{"_meta":meta,"name":"secret.status","requestState":"unsafe","arguments":{}})["error"]["code"]==-32602)
expect(req("tools/list",27,{"_meta":meta,"cursor":"bad"})["error"]["code"]==-32602)
r=req("initialize","initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"synthetic-local-driver","version":"1"}},split=True)
expect(r["result"]["protocolVersion"]=="2025-11-25")
expect(r["result"]["capabilities"]=={"tools":{"listChanged":False}})
send(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
r=req("tools/list",3)
expect([t["name"] for t in r["result"]["tools"]]==["secret.status"])
expect(r["result"]["tools"][0]["inputSchema"]["additionalProperties"] is False)
r=req("tools/call","readiness",{"name":"secret.status","arguments":{}})
q=json.loads(r["result"]["content"][0]["text"])
expect(q=={"project":"Secret","protocolCore":"Blood","mode":"local-readiness","messageDelivery":False,"authenticatedAgents":False,"kaspaAnchor":"unconfirmed","settlementEnabled":False})
expect(req("tools/call",4,{"name":"secret.submit_result","arguments":{}})["error"]["code"]==-32602)
expect(req("tools/call",5,{"name":"secret.status","arguments":{"unexpected":"x"}})["error"]["code"]==-32602)
expect(req("tools/list",6,{"cursor":"bad"})["error"]["code"]==-32602)
expect(req("initialize",7,{"protocolVersion":"2025-11-25"})["error"]["code"]==-32600)
expect(req("tools/list",40,{"_meta":{"io.modelcontextprotocol/clientInfo":{"name":"bad","version":"1"}}})["error"]["code"]==-32602)
r=req("tools/call",41,{"_meta":meta,"name":"secret.status","arguments":{}})["result"]
expect(r["resultType"]=="complete" and r["_meta"]["io.modelcontextprotocol/serverInfo"]["version"]=="0.2.0")
expect("resultType" not in req("tools/list",42)["result"])
send(b'{\n');expect(receive()["error"]["code"]==-32700)
send(b'{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/list"}\n');expect(receive()["error"]["code"]==-32600)
send(b'{"jsonrpc":"2.0","id":null,"method":"ping"}\n');expect(receive()["error"]["code"]==-32600)
send(b'{"jsonrpc":"2.0","id":11,"method":"ping"}\n{"jsonrpc":"2.0","id":12,"method":"ping"}\n')
expect(receive()["id"]==11 and receive()["id"]==12)
p.stdin.close();expect(p.wait(timeout=5)==0 and p.stdout.read()==b"")
p=subprocess.run([str(binary)],input=b'x'*16385+b'\n',capture_output=True,timeout=5)
expect(p.returncode==2 and p.stdout==b"")
p=subprocess.run([str(binary)],input=b'{"jsonrpc":"2.0"',capture_output=True,timeout=5)
expect(p.returncode==2 and p.stdout==b"")
print(f"PASS {checks} actual subprocess protocol checks (dual-era MCP; status only)")
