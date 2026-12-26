"""Actual isolated native relay + independently rebuilt Ivy V2 synthetic endpoints.
No raw packets, keys, private logs, or state published. No production claims.
"""
import fcntl,hashlib,json,os,pathlib,re,socket,struct,subprocess,sys,tempfile
binary,agent=map(lambda p:pathlib.Path(p).resolve(),sys.argv[1:3])
outer=sys.argv[3];expected=sys.argv[4]
assert hashlib.sha256(agent.read_bytes()).hexdigest()==expected
assert os.readlink('/proc/self/ns/net')!=outer
assert [r.split(':',1)[0].strip() for r in pathlib.Path('/proc/net/dev').read_text().splitlines()[2:]]==['lo']
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
    flags=struct.unpack('16sh',fcntl.ioctl(s.fileno(),0x8913,struct.pack('16sh',b'lo',0))[:18])[1]
    fcntl.ioctl(s.fileno(),0x8914,struct.pack('16sh',b'lo',flags|1))
for line in pathlib.Path('/proc/net/route').read_text().splitlines()[1:]:
    row=line.split()
    assert not row or (row[0]=='lo' and row[1]!='00000000')
os.umask(0o077)
p=subprocess.Popen([str(binary),'--synthetic-relay-lab'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
checks=0;calls=0;connections=0
H=lambda b:hashlib.sha256(b).hexdigest()
def check(value):
    global checks
    assert value
    checks+=1
def exact(s,n):
    out=bytearray()
    while len(out)<n:
        b=s.recv(n-len(out));assert b
        out.extend(b)
    return bytes(out)
def transfer(op,slot,payload=b'',declared=None):
    global connections
    connections+=1
    with socket.create_connection(('127.0.0.1',port),timeout=4) as s:
        h=struct.pack('<4sBBHI',b'SRL1',op,0,slot,len(payload) if declared is None else declared)
        s.sendall(h[:5]);s.sendall(h[5:]+payload)
        status,length=struct.unpack('<BI',exact(s,5))
        return status,exact(s,length)
def cli(root,role,act,arg,now,expected_ok=True):
    global calls
    calls+=1
    r=subprocess.run([str(agent),'--synthetic-local-v2-lab',str(root),role,act,str(arg),str(now)],capture_output=True,timeout=30)
    if not expected_ok:
        check(r.returncode==2 and not r.stdout.strip())
        return None
    assert r.returncode==0,r.stderr.decode(errors='replace')
    result=json.loads(r.stdout)
    assert result['ok'] and not any(result[k] for k in ['networkContacted','walletUsed','anchorConfirmed','productionAuthenticated','apiDeployed','fullWorkspaceRollbackProtected'])
    return result
def private_write(path,raw):
    path.write_bytes(raw);path.chmod(0o600)
try:
    ready=p.stdout.readline().strip();port=int(re.fullmatch(r'SECRET_RELAY_LAB 127\.0\.0\.1:(\d+)',ready)[1])
    roots={r:pathlib.Path(tempfile.mkdtemp(prefix='secret-ivy002-relay-proof-'+r+'-',dir='/tmp')) for r in ('sender','recipient','worker')}
    for r,root in roots.items():
        check(cli(root,'admin','trust-init','-',1000)['trustRevision']==1)
        check(cli(root,r,'init','-',1000)['roleInitialized'])
    order=[('sender','recipient'),('recipient','sender'),('recipient','worker'),('worker','recipient'),('worker','recipient'),('recipient','worker'),('recipient','sender'),('sender','recipient')]
    check(transfer(2,1)==(3,b''))
    for slot,(sender,recipient) in enumerate(order,1):
        sent=cli(roots[sender],sender,'send',slot,1000+2*slot)
        wire=(roots[sender]/f'message-{slot}.bin').read_bytes()
        check(wire[:8]==b'SECRETV1' and H(wire)==sent['wireSha256'])
        check(transfer(1,slot,wire)==(0,b''))
        if slot==1:
            check(transfer(1,slot,wire)==(1,b''))
            changed=bytearray(wire);changed[-1]^=1
            check(transfer(1,slot,bytes(changed))==(2,b''))
            before={x.name:H(x.read_bytes()) for x in roots[recipient].glob('*.ledger')}
            private_write(roots[recipient]/f'message-{slot}.bin',changed)
            cli(roots[recipient],recipient,'receive',slot,1001+2*slot,False)
            check(before=={x.name:H(x.read_bytes()) for x in roots[recipient].glob('*.ledger')})
        status,payload=transfer(2,slot)
        check(status==0 and payload==wire)
        private_write(roots[recipient]/f'message-{slot}.bin',payload)
        received=cli(roots[recipient],recipient,'receive',slot,1001+2*slot)
        check(received['wireSha256']==sent['wireSha256'])
    end={r:cli(root,r,'status','-',1018) for r,root in roots.items()}
    check([end[x]['authenticatedMessages'] for x in ('sender','recipient','worker')]==[4,8,4])
    check(end['sender']['parentStatus']==end['recipient']['parentStatus']=='Receipted')
    check(end['recipient']['childStatus']==end['worker']['childStatus']=='Receipted')
    check(end['sender']['receiptCommitment'] is not None and end['worker']['receiptCommitment'] is not None)
    # Load: 992 extra synthetic opaque digest frames, not independently authenticated agents.
    for i in range(9,1001):
        opaque=hashlib.sha256(f'public synthetic relay frame {i}'.encode()).digest()
        check(transfer(1,i,opaque)==(0,b''))
        check(transfer(2,i)==(0,opaque))
    check(transfer(1,0,b'x')==(4,b''))
    check(transfer(1,1025,b'x')==(4,b''))
    check(transfer(1,1024,b'',32769)==(4,b''))
    check(transfer(2,1001)==(3,b''))
finally:
    p.terminate();p.wait(timeout=5)
print(json.dumps({'checked':checks,'native_relay_connections':connections,'native_agent_calls':calls,'actual_encrypted_agent_messages':8,'synthetic_opaque_load_frames':992,'actual_roles':3,'distinct_role_roots':3,'all_separate_processes':True,'signed_receipts':2,'real_providers':False,'external_network':False,'anchor_confirmed':False,'production_authentication':False,'concurrent_agent_benchmark':False},sort_keys=True))
