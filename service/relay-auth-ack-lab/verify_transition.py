#!/usr/bin/env python3
"""Synthetic-only independent signed recipient ACK transition review."""
import argparse,contextlib,hashlib,json,os,re,secrets,selectors,signal,struct,subprocess,sys,tempfile,time
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument('--binary',type=Path,required=True);p.add_argument('--binary-sha',required=True)
p.add_argument('--qa-dir',type=Path,required=True);p.add_argument('--fixture',type=Path,required=True)
p.add_argument('--sealer',type=Path,required=True);p.add_argument('--outer',required=True)
a=p.parse_args();assert __debug__
H=lambda b:hashlib.sha256(b).digest()
assert H(a.binary.read_bytes()).hex()==a.binary_sha
assert H(a.fixture.read_bytes()).hex()=='86e24ca2dcb55485bb5f3480cee07b7d42992e91d7260d1a22abdb942fa02eae'
assert H(a.sealer.read_bytes()).hex()=='6d6e205794a4f26ab76126ff8b012251ebf46f5c1c4632a5e0e6aa9146c90bdb'
sys.path.insert(0,str(a.qa_dir.resolve()))
from native_gateway_qa import ScopedFixture,assert_isolated
from authority_oracle import payload,freshness_body,sign_body,FRESH,receipt_sig_input,Ed25519PrivateKey
from reference_kat import Reference
from wire_oracle import signature_input
assert_isolated(a.outer)
fd=os.open('/tmp',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
    mid=re.search(r'^mnt_id:\s*(\d+)$',Path(f'/proc/self/fdinfo/{fd}').read_text(),re.M)
    mount=[r for r in Path('/proc/self/mountinfo').read_text().splitlines() if r.split()[0]==mid.group(1) and r.split()[4]=='/tmp']
finally:os.close(fd)
assert len(mount)==1
fs=mount[0].split(' - ',1)[1].split()[0]
assert fs in ('ext4','tmpfs')
os.umask(0o077)
labels=[];calls=0;crashes=0
def check(ok,name):
    assert ok,name;labels.append(name)
def inv(r):
    rows={}
    for f in [r,*sorted(r.iterdir())]:
        s=f.lstat();x=(s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns)
        if f.is_file() and not f.is_symlink():x+=(f.read_bytes(),)
        rows[f.name if f!=r else '.']=x
    return rows
def call(mode,root,*args,ok=True):
    global calls
    cmd=[str(a.binary),'--synthetic-auth-ack-'+mode,str(root),*(x.hex() if isinstance(x,bytes) else str(x) for x in args)]
    r=subprocess.run(cmd,capture_output=True,timeout=10,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
    calls+=1
    assert r.returncode==(0 if ok else 2) and not r.stderr,'unexpected native ACK process outcome'
    if not ok:assert not r.stdout
    return json.loads(r.stdout) if r.stdout else None
def refuse(label,mode,root,*args):
    before=inv(root);call(mode,root,*args,ok=False);check(inv(root)==before,label)
def queue(wire,slot,ack=False):
    b=struct.pack('<8sQHIHBI',b'SDR2Q001',2 if ack else 1,1,len(wire),slot,ack,len(wire))+wire
    return b+H(b)
def state(root,wire,slot,phase,ticket=b'',sig=b''):
    raw=(root/'relay.authack').read_bytes();assert raw[:8]==b'SRAUTH01' and H(raw[:-32])==raw[-32:]
    hn,bn,cn,tn,sn=struct.unpack('<IIIHH',raw[363:379])
    assert raw[314]==phase and 379+hn+bn+cn+tn+sn+32==len(raw)
    end=379+hn
    assert raw[end:end+bn]==queue(wire,slot)
    end+=bn;assert raw[end:end+cn]==queue(wire,slot,phase==2);end+=cn
    assert raw[end:end+tn]==ticket and raw[end+tn:end+tn+sn]==sig
    return raw
def receipt_commit(anchor,scope,epoch,slot,wire,spk,rpk,sg,rg,ticket):
    workspace=wire[12:28];task=wire[28:44];message=wire[44:60];sender=wire[60:76];recipient=wire[76:92];corr=wire[92:108]
    seq,expiry=struct.unpack('<QQ',wire[108:124])
    rev=struct.unpack('<Q',ticket[72:80])[0]
    return H(b'SECRET-SRL2-RECEIVER-ACK-REVIEW-V1'+bytes([2])+scope+struct.pack('<QH',epoch,slot)
             +workspace+anchor[24:56]+anchor[56:88]+sender+recipient+spk+rpk+struct.pack('<QQ',sg,rg)
             +task+message+corr+struct.pack('<QBQ',seq,wire[10],expiry)+H(wire)
             +struct.pack('<Q',rev)+ticket[80:112]+H(ticket)+ticket[112:144]+ticket[152:160])
def newroot():
    return Path(tempfile.mkdtemp(prefix='secret-ivy003-authack-review-',dir='/tmp'))
f=ScopedFixture(a.outer,mode='runtime',v3_path=a.fixture,v3_pin='86e24ca2dcb55485bb5f3480cee07b7d42992e91d7260d1a22abdb942fa02eae')
try:
    sender,receiver=f.member('sender'),f.member('recipient')
    sp=f.prov['sender'];rp=f.prov['recipient'];sg,rg=len(sp['public']),len(rp['public'])
    assert sg==rg==1
    sk=Ed25519PrivateKey.from_private_bytes(rp['seed'])
    sender_sk=Ed25519PrivateKey.from_private_bytes(sp['seed'])
    anchor=(f.roles['recipient']/'endpoint.anchor').read_bytes()
    assert anchor[:8]==b'SECANC03' and H(anchor[:-32])==anchor[-32:]
    scope=H(b'synthetic operator-scoped queue');epoch=7;slot=12
    body=payload(1,scopes=3,title='Synthetic ACK review',brief='Synthetic only '+secrets.token_hex(12))
    cmd=[str(a.sealer),str(f.roles['sender']),receiver.hex(),secrets.token_bytes(16).hex(),
         secrets.token_bytes(16).hex(),'00'*16,'1',str(int(time.time())+180),body.hex()]
    z=subprocess.run(cmd,capture_output=True,timeout=10,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
    assert z.returncode==0 and not z.stderr
    wire=bytes.fromhex(z.stdout.decode().strip())
    # Independently verify/decrypt on fixture recipient side only.
    ref=Reference();aad=wire[:152];n=aad[124:148];cipher=wire[152:-64]
    key=rp['pairs'][sender,receiver,sg,rg][0]
    assert ref.verify(sp['public'][-1],signature_input(n,aad,cipher),wire[-64:])
    assert ref.decrypt(key,n,aad,cipher)==body and body not in wire
    check(True,'distinct synthetic receiver independently authenticated/decrypted original native V3 envelope')
    owner_before=f.snapshot()
    rev=f.a['history'][-1]['revision'];pin=f.a['history'][-1]['pin'];hist=f.a['history_wire']
    def init(root):
        call('init',root,anchor,hist,rev,pin,scope,epoch,slot,wire)
        state(root,wire,slot,0)
    def ticket(ch,ttl=40,owner=None):
        now=int(time.time())
        v=freshness_body(workspace=f.a['workspace'],member=receiver,genesis=f.a['genesis'],
                         revision=rev,pin=pin,challenge=ch,issued=now,expiry=now+ttl)
        return sign_body(owner or Ed25519PrivateKey.from_private_bytes(f.a['seed']),FRESH,v)
    def sign(t,scope0=scope,ep=epoch,sl=slot,who=sk):
        c=receipt_commit(anchor,scope0,ep,sl,wire,sp['public'][-1],rp['public'][-1],sg,rg,t)
        return who.sign(receipt_sig_input(c))
    root=newroot();expiry_root=newroot();pending_root=newroot();bad_root=newroot()
    bad=bytearray(anchor);bad[8]^=1;bad=bytes(bad[:-32])+H(bytes(bad[:-32]))
    refuse('self-supplied unrelated public anchor and real signed history refused before lock','init',bad_root,bad,hist,rev,pin,scope,epoch,slot,wire)
    init(root);init(expiry_root);init(pending_root)
    # Owner-signed ticket for a client-chosen challenge cannot become pending.
    fake=ticket(H(b'client chosen challenge'))
    refuse('signed owner ticket for non-issued challenge before issue refused','commit',root,fake,sign(fake))
    p0=call('issue',root);ch=bytes.fromhex(p0['challenge'])
    check(len(ch)==32 and any(ch) and p0['expiry']-p0['issued']==60,'native server challenge generated and expiry bounded')
    prior=inv(root);assert call('issue',root)==p0;check(inv(root)==prior,'cold issue retry same challenge no mutation')
    t=ticket(ch);sig=sign(t)
    refuse('signed ticket for different independently chosen challenge refused','commit',root,fake,sign(fake))
    refuse('untrusted owner signature refused','commit',root,ticket(ch,owner=Ed25519PrivateKey.generate()),sig)
    refuse('registered sender signature cannot substitute recipient signature','commit',root,t,sign(t,who=sender_sk))
    refuse('wrong scope signed proof refused','commit',root,t,sign(t,scope0=H(b'wrong scope')))
    refuse('wrong candidate epoch signed proof refused','commit',root,t,sign(t,ep=epoch+1))
    refuse('wrong slot signed proof refused','commit',root,t,sign(t,sl=slot+1))
    refuse('public hash ACK cannot substitute for signature','commit',root,t,H(wire))
    bad_sig=bytes([sig[0]^1])+sig[1:]
    refuse('tampered signature refused','commit',root,t,bad_sig)
    # Real native process dies after stable atomic replacement, before success.
    child=subprocess.Popen([str(a.binary),'--synthetic-auth-ack-hold',str(root),t.hex(),sig.hex()],
                           stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    calls+=1
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(child.stdout,selectors.EVENT_READ);assert sel.select(8)
        check(child.stdout.readline()==b'SECRET_AUTH_ACK_HELD\n','actual native postcommit barrier reached before ack')
        state(root,wire,slot,2,t,sig);assert child.poll() is None
        child.send_signal(signal.SIGKILL);assert child.wait(timeout=6)==-signal.SIGKILL;crashes+=1
        check(not child.stdout.read(),'killed native process emitted no success ACK')
    finally:
        if child.poll() is None:child.kill();child.wait()
        child.stdin.close();child.stdout.close();child.stderr.close()
    after=inv(root)
    r=call('commit',root,t,sig)
    check(r=={'authenticatedTransportAck':True,'duplicate':True,'syntheticOnly':True,'taskAuthority':False} and inv(root)==after,
          'cold exact authorized receipt retry no duplicate effect or disk change')
    alternate=ticket(ch,ttl=39)
    refuse('different validly signed ticket cannot replace terminal ACK proof','commit',root,alternate,sign(alternate))
    check(f.snapshot()==owner_before,'relay never changed independent owner or receiver endpoint roots')
    # Another root demonstrates expiry separately from observed revocation.
    q=call('issue',expiry_root);c2=bytes.fromhex(q['challenge']);t2=ticket(c2,ttl=5);s2=sign(t2)
    r=call('commit',expiry_root,t2,s2);assert r['duplicate'] is False
    state(expiry_root,wire,slot,2,t2,s2)
    before=inv(expiry_root);r=call('commit',expiry_root,t2,s2);assert r['duplicate'] is True and inv(expiry_root)==before
    q3=call('issue',pending_root);t3=ticket(bytes.fromhex(q3['challenge']));s3=sign(t3)
    exp=int.from_bytes(t2[152:160],'little');time.sleep(max(0,exp+1-time.time()))
    refuse('expired exact persisted receipt refused unchanged','commit',expiry_root,t2,s2)
    check(f.revoke('recipient')==2,'independent native V3 owner signed recipient revocation')
    rev2=f.a['history'][-1]['revision'];pin2=f.a['history'][-1]['pin'];h2=f.a['history_wire']
    assert rev2==2 and int.from_bytes(t[152:160],'little')>int(time.time())
    call('floor',root,rev2,pin2,h2)
    state(root,wire,slot,2,t,sig)
    refuse('locally observed revocation refuses prior still-unexpired exact ACK','commit',root,t,sig)
    call('floor',pending_root,rev2,pin2,h2)
    st=state(pending_root,wire,slot,0)
    check(st[315:347]==bytes(32),'new signed floor invalidates earlier pending challenge')
    refuse('old pending ticket cannot commit after signed floor advance','commit',pending_root,t3,s3)
    refuse('revoked recipient cannot obtain new challenge','issue',pending_root)
    refuse('older exact signed registry may not lower local floor','floor',root,rev,pin,hist)
finally:
    f.close()
print(json.dumps({'nativeBinarySha256':a.binary_sha,'filesystem':fs,'nativeAckSubprocesses':calls,
                  'assertionGroups':len(labels),'checks':labels,'actualPostCommitSigkill':crashes,
                  'independentTypedRecipientDecryption':True,'receiptAndTerminalQueueSameImage':True,
                  'exactColdRetryNoMutation':True,'actualSignedObservedRevocation':True,
                  'noPublicHashAck':True,'noTaskEffectAuthority':True,'externalNetwork':False,'walletUsed':False,'realProviders':False},sort_keys=True))

