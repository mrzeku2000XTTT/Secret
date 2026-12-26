"""Actual independent native processes for all seven encrypted typed payload kinds.
The fixed fixture keys are public synthetic only. No private content or state writes.
"""
import fcntl,hashlib,json,os,pathlib,re,socket,struct,subprocess,sys
here=pathlib.Path(__file__).resolve().parent
binary,relay=map(lambda x:pathlib.Path(x).resolve(),sys.argv[1:3])
outer=sys.argv[3]
assert os.readlink('/proc/self/ns/net')!=outer
assert [r.split(':',1)[0].strip() for r in pathlib.Path('/proc/net/dev').read_text().splitlines()[2:]]==['lo']
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
 flags=struct.unpack('16sh',fcntl.ioctl(s.fileno(),0x8913,struct.pack('16sh',b'lo',0))[:18])[1]
 fcntl.ioctl(s.fileno(),0x8914,struct.pack('16sh',b'lo',flags|1))
for line in pathlib.Path('/proc/net/route').read_text().splitlines()[1:]:
 row=line.split();assert not row or (row[0]=='lo' and row[1]!='00000000')
vectors=json.loads((here.parent/'tasks'/'VECTORS.json').read_text())
p=subprocess.Popen([str(relay),'--synthetic-relay-lab'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
calls=checks=connections=0
def check(ok):
 global checks
 assert ok
 checks+=1
def run(mode,tag,raw,ok=True):
 global calls
 calls+=1
 r=subprocess.run([str(binary),'--synthetic-typed-wire',mode,str(tag)],input=raw,capture_output=True,timeout=30)
 check((r.returncode==0)==ok)
 if not ok:check(not r.stdout)
 return r.stdout
def recv(s,n):
 out=bytearray()
 while len(out)<n:
  data=s.recv(n-len(out));assert data;out.extend(data)
 return bytes(out)
def transfer(op,slot,body=b''):
 global connections
 connections+=1
 with socket.create_connection(('127.0.0.1',port),timeout=4) as s:
  s.sendall(struct.pack('<4sBBHI',b'SRL1',op,0,slot,len(body))+body)
  code,n=struct.unpack('<BI',recv(s,5))
  return code,recv(s,n)
try:
 port=int(re.fullmatch(r'SECRET_RELAY_LAB 127\.0\.0\.1:(\d+)',p.stdout.readline().strip())[1])
 nonces=set()
 for v in vectors:
  tag=v['tag'];plain=bytes.fromhex(v['bytes'])
  digest=hashlib.sha256(b'SECRET_TYPED_PAYLOAD_V1'+plain).hexdigest().encode()
  check(digest.decode()==v['digest'])
  wire=run('seal',tag,plain)
  check(wire[:8]==b'SECRETV1' and wire[10]==tag and plain not in wire)
  nonce=wire[124:148];check(len(nonce)==24 and any(nonce) and nonce not in nonces);nonces.add(nonce)
  check(transfer(1,tag,wire)==(0,b''))
  status,got=transfer(2,tag);check(status==0 and got==wire)
  check(run('open',tag,got)==digest)
  changed=bytearray(got);changed[-1]^=1
  run('open',tag,changed,False)
  changed=bytearray(got);changed[152]^=1
  run('open',tag,changed,False)
  run('open',tag%7+1,got,False)
  run('seal',tag,plain[:-1],False)
  # same exact authenticated bytes can be replayed at wire-only layer; no authority is granted.
 check(len(nonces)==7)
finally:
 p.terminate();p.wait(timeout=5)
print(json.dumps({'typed_message_kinds':len(vectors),'native_agent_wire_calls':calls,'native_relay_connections':connections,'checks':checks,'fresh_unique_nonces':len(nonces),'tamper_refused':True,'actual_tasks_applied':False,'replay_policy':'not implemented in wire-only lab; delegated to existing durable authenticated state','production_auth':False,'external_network':False,'anchor_confirmed':False},sort_keys=True))
