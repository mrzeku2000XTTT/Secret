#!/usr/bin/env python3
"""Private stdio integration; all actors synthetic, no provider, wallet or external connection."""
import argparse,hashlib,json,os,re,secrets,selectors,signal,struct,subprocess,sys,tempfile,time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey,Ed25519PrivateKey
p=argparse.ArgumentParser()
for k in ('owner','receiver','control','fixture','sealer','qa-dir'):p.add_argument('--'+k,type=Path,required=True)
for k in ('owner-sha','receiver-sha','outer'):p.add_argument('--'+k,required=True)
a=p.parse_args();assert __debug__
H=lambda x:hashlib.sha256(x).digest()
for path,pin in [(a.owner,a.owner_sha),(a.receiver,a.receiver_sha),(a.control,'c2bac7566ff916e7ead8aa846d6d82bbf1cedabca429ddd900bef1a1afd65025'),(a.fixture,'86e24ca2dcb55485bb5f3480cee07b7d42992e91d7260d1a22abdb942fa02eae'),(a.sealer,'6d6e205794a4f26ab76126ff8b012251ebf46f5c1c4632a5e0e6aa9146c90bdb')]:
    assert path.is_file() and H(path.read_bytes()).hex()==pin
sys.path.insert(0,str(a.qa_dir.resolve()))
from native_gateway_qa import ScopedFixture,assert_isolated
from authority_oracle import payload,freshness_body,sign_body,FRESH,receipt_sig_input
from reference_kat import Reference
from wire_oracle import signature_input
assert_isolated(a.outer)
fd=os.open('/tmp',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
    mid=re.search(r'^mnt_id:\s*(\d+)$',Path(f'/proc/self/fdinfo/{fd}').read_text(),re.M)
    mount=[r for r in Path('/proc/self/mountinfo').read_text().splitlines() if r.split()[0]==mid.group(1) and r.split()[4]=='/tmp']
finally:os.close(fd)
assert len(mount)==1
fs=mount[0].split(' - ',1)[1].split()[0];assert fs in ('ext4','tmpfs')
os.umask(0o077);ENV={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'}
labels=[];counts={'control':0,'owner':0,'receiver':0,'sealer':0,'pipeline':0,'sigkill':0}
def check(ok,label):assert ok,label;labels.append(label)
def inv(r):
    rows={}
    for f in [r,*sorted(r.iterdir())]:
        s=f.lstat();x=(s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns)
        if f.is_file() and not f.is_symlink():x+=(f.read_bytes(),)
        rows[f.name if f!=r else '.']=x
    return rows
def cmd(kind,mode,*args):
    if kind=='owner':path=a.owner;prefix='--synthetic-auth-pipe-'
    elif kind=='receiver':path=a.receiver;prefix='--synthetic-receipt-route-'
    else:path=a.control;prefix='--synthetic-auth-ack-'
    return [str(path),prefix+mode,*(x.hex()if isinstance(x,bytes)else str(x)for x in args)]
def call(kind,mode,*args,data=b'',ok=True):
    counts[kind]+=1
    r=subprocess.run(cmd(kind,mode,*args),input=data,capture_output=True,timeout=10,env=ENV)
    assert r.returncode==(0 if ok else 2) and not r.stderr,kind+' '+mode+' unexpected native result'
    if not ok:assert not r.stdout
    return r.stdout
def refusal(label,kind,mode,*args,data=b'',roots=()):
    before={r:inv(r)for r in roots};call(kind,mode,*args,data=data,ok=False)
    check(all(inv(r)==v for r,v in before.items()),label)
def newroot(pre):return Path(tempfile.mkdtemp(prefix=pre,dir='/tmp'))
def checked_wire(wire,p,sp,rp,sg,rg,body):
    aad=wire[:152];n=aad[124:148];cipher=wire[152:-64];ref=Reference()
    assert ref.verify(sp['public'][-1],signature_input(n,aad,cipher),wire[-64:])
    key=rp['pairs'][sp['member'],rp['member'],sg,rg][0]
    assert ref.decrypt(key,n,aad,cipher)==body and body not in wire
def receipt_commit(anchor,scope,epoch,slot,wire,spk,rpk,sg,rg,ticket):
    seq,expiry=struct.unpack('<QQ',wire[108:124]);rev=struct.unpack('<Q',ticket[72:80])[0]
    return H(b'SECRET-SRL2-RECEIVER-ACK-REVIEW-V1'+bytes([2])+scope+struct.pack('<QH',epoch,slot)
             +wire[12:28]+anchor[24:56]+anchor[56:88]+wire[60:76]+wire[76:92]+spk+rpk+struct.pack('<QQ',sg,rg)
             +wire[28:44]+wire[44:60]+wire[92:108]+struct.pack('<QBQ',seq,wire[10],expiry)+H(wire)
             +struct.pack('<Q',rev)+ticket[80:112]+H(ticket)+ticket[112:144]+ticket[152:160])
def terminal(root,wire,slot,ticket,sig,phase):
    raw=(root/'relay.authack').read_bytes();assert raw[:8]==b'SRAUTH01' and H(raw[:-32])==raw[-32:]
    assert raw[314]==phase;hn,bn,cn,tn,sn=struct.unpack('<IIIHH',raw[363:379]);at=379+hn
    def q(ack):
        z=struct.pack('<8sQHIHBI',b'SDR2Q001',2 if ack else 1,1,len(wire),slot,ack,len(wire))+wire
        return z+H(z)
    assert raw[at:at+bn]==q(False);at+=bn
    assert raw[at:at+cn]==q(phase==2);at+=cn
    assert raw[at:at+tn]==ticket and raw[at+tn:at+tn+sn]==sig and at+tn+sn+32==len(raw)
def inspect_offer(raw,scope,epoch,slot,wire,challenge,revision,pin,issued,expiry):
    b=(b'SRAREQ01'+scope+struct.pack('<QHQQ',epoch,slot,issued,expiry)+challenge+struct.pack('<Q',revision)+pin+struct.pack('<I',len(wire))+wire)
    assert raw==b+H(b)
def altered(raw,off,val):
    b=raw[:-32];b=b[:off]+val+b[off+len(val):];return b+H(b)
def raw_proof(ticket,sig):
    b=b'SRARSP01'+ticket+sig;return b+H(b)
def pipeline(root,route,endpoint,ticket,hold=False):
    ch=[]
    try:
        first=subprocess.Popen(cmd('owner','offer',root),stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=ENV);ch.append(first)
        second=subprocess.Popen(cmd('receiver','prove',route,endpoint,ticket),stdin=first.stdout,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=ENV);ch.append(second)
        first.stdout.close()
        third=subprocess.Popen(cmd('owner','hold'if hold else'accept',root),stdin=second.stdout,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=ENV);ch.append(third)
        second.stdout.close()
        counts['owner']+=2;counts['receiver']+=1;counts['pipeline']+=1
        if hold:
            with selectors.DefaultSelector() as sel:
                sel.register(third.stdout,selectors.EVENT_READ);assert sel.select(12)
            assert third.stdout.readline()==b'SECRET_AUTH_PIPE_HELD\n' and third.poll()is None
        else:
            out,_=third.communicate(timeout=12);assert third.returncode==0
        assert first.wait(timeout=12)==0 and second.wait(timeout=12)==0
        assert not first.stderr.read() and not second.stderr.read()
        if hold:
            third.send_signal(signal.SIGKILL);assert third.wait(timeout=5)==-signal.SIGKILL
            counts['sigkill']+=1;assert not third.stdout.read() and not third.stderr.read()
            return None
        return json.loads(out)
    finally:
        for proc in ch:
            if proc.poll()is None:proc.kill();proc.wait(timeout=5)
            for file in (proc.stdin,proc.stdout,proc.stderr):
                if file and not file.closed:file.close()
f=ScopedFixture(a.outer,mode='runtime',v3_path=a.fixture,v3_pin='86e24ca2dcb55485bb5f3480cee07b7d42992e91d7260d1a22abdb942fa02eae')
try:
    sender,receiver=f.member('sender'),f.member('recipient');sp=f.prov['sender'];rp=f.prov['recipient']
    sg,rg=len(sp['public']),len(rp['public']);assert sg==rg==1
    endpoint=f.roles['recipient'];anchor=(endpoint/'endpoint.anchor').read_bytes()
    scope=H(b'independent synthetic recipient route');epoch=23;slot=17
    body=payload(1,scopes=3,title='Transport-only receipt',brief='Synthetic '+secrets.token_hex(12))
    z=subprocess.run([str(a.sealer),str(f.roles['sender']),receiver.hex(),secrets.token_bytes(16).hex(),secrets.token_bytes(16).hex(),'00'*16,'1',str(int(time.time())+180),body.hex()],capture_output=True,timeout=10,env=ENV);counts['sealer']+=1
    assert z.returncode==0 and not z.stderr;wire=bytes.fromhex(z.stdout.decode().strip())
    checked_wire(wire,endpoint,sp,rp,sg,rg,body);check(True,'independent oracle confirms exact original native sender signature and plaintext')
    rev=f.a['history'][-1]['revision'];pin=f.a['history'][-1]['pin'];history=f.a['history_wire']
    root=newroot('secret-ivy003-authack-pipe-');route=newroot('secret-ivy004-receipt-route-')
    old=f.snapshot()
    call('receiver','init',route,endpoint,scope,epoch,slot,H(wire))
    b=b'SRARTE01'+anchor+scope+struct.pack('<QH',epoch,slot)+H(wire)
    check((route/'transport.route').read_bytes()==b+H(b),'independent recipient route pins exact anchor coordinate and ciphertext before data transport')
    refusal('route rebootstrap with same coordinate cannot overwrite','receiver','init',route,endpoint,scope,epoch,slot,H(wire),roots=(route,endpoint))
    refusal('route rebootstrap with different coordinate cannot overwrite','receiver','init',route,endpoint,scope,epoch+1,slot,H(wire),roots=(route,endpoint))
    call('control','init',root,anchor,history,rev,pin,scope,epoch,slot,wire)
    refusal('no offer before owner-generated challenge','owner','offer',root,roots=(root,))
    issue=json.loads(call('control','issue',root));ch=bytes.fromhex(issue['challenge'])
    ticket=f.freshness('recipient',ch)
    before=inv(root);frame=call('owner','offer',root)
    inspect_offer(frame,scope,epoch,slot,wire,ch,rev,pin,issue['issued'],issue['expiry'])
    check(inv(root)==before and call('owner','offer',root)==frame,'exact canonical offer is read-only and stable across native reopen')
    frozen=inv(route)
    p=call('receiver','prove',route,endpoint,ticket,data=frame)
    assert len(p)==328 and p[:8]==b'SRARSP01' and p[8:232]==ticket and p==raw_proof(ticket,p[232:296])
    sig=p[232:296];commit=receipt_commit(anchor,scope,epoch,slot,wire,sp['public'][-1],rp['public'][-1],sg,rg,ticket)
    Ed25519PublicKey.from_public_bytes(rp['public'][-1]).verify(sig,receipt_sig_input(commit))
    check(True,'separate native receiver signed exact proof; independent recipient public signature verification passed')
    check(call('receiver','prove',route,endpoint,ticket,data=frame)==p and inv(route)==frozen and f.snapshot()==old,'deterministic retry read-only recipient challenge proof and private endpoint roots unchanged')
    refusal('wrong local endpoint identity cannot sign route proof','receiver','prove',route,f.roles['sender'],ticket,data=frame,roots=(route,endpoint,f.roles['sender']))
    refusal('owner-signed freshness for other challenge refused','receiver','prove',route,endpoint,f.freshness('recipient',H(b'wrong-challenge')),data=frame,roots=(route,endpoint))
    refusal('owner-signed freshness for other member refused','receiver','prove',route,endpoint,f.freshness('sender',ch),data=frame,roots=(route,endpoint))
    bad_ticket=ticket[:-1]+bytes([ticket[-1]^1])
    refusal('tampered signed freshness refused','receiver','prove',route,endpoint,bad_ticket,data=frame,roots=(route,endpoint))
    variants=[
      ('wrong independent route scope',altered(frame,8,H(b'not-scope'))),('wrong route epoch',altered(frame,40,struct.pack('<Q',epoch+1))),
      ('wrong pinned slot',altered(frame,48,struct.pack('<H',slot+1))),('wrong floor pin',altered(frame,106,H(b'not-floor'))),
      ('wrong offered revision',altered(frame,98,struct.pack('<Q',rev+1))),('wrong offered challenge',altered(frame,66,H(b'not-challenge'))),
      ('changed ciphertext despite valid frame checksum',altered(frame,142+152,bytes([wire[152]^1]))),
      ('truncated frame',frame[:-1]),('extra bytes after frame',frame+b'X'),('oversized input',b'X'*32943),
      ('malformed corruption checksum',frame[:-1]+bytes([frame[-1]^1]))]
    for label,raw in variants:
        refusal(label+' refused unchanged','receiver','prove',route,endpoint,ticket,data=raw,roots=(route,endpoint))
    # Valid independent route and owner challenge for a structurally complete,
    # but unauthentic encrypted message: native receiver must verify actual crypto.
    broken=wire[:-1]+bytes([wire[-1]^1]);r2=newroot('secret-ivy003-authack-pipe-');q2=newroot('secret-ivy004-receipt-route-')
    call('receiver','init',q2,endpoint,scope,epoch,slot,H(broken));call('control','init',r2,anchor,history,rev,pin,scope,epoch,slot,broken)
    i2=json.loads(call('control','issue',r2));t2=f.freshness('recipient',bytes.fromhex(i2['challenge']));b2=call('owner','offer',r2)
    refusal('independently pinned but bad encrypted sender signature refused by actual native decryption path','receiver','prove',q2,endpoint,t2,data=b2,roots=(r2,q2,endpoint))
    # Valid sender signature and AEAD, but malformed typed message: native
    # receiver must validate the actual decrypted body before signing.
    bad_plain=bytes([body[0]^1])+body[1:]
    aad=bytearray(wire[:152]);aad[124:148]=secrets.token_bytes(24);aad=bytes(aad);nonce=aad[124:148]
    ref=Reference();key=rp['pairs'][sender,receiver,sg,rg][0]
    bad_cipher=ref.encrypt(key,nonce,aad,bad_plain)
    malformed=aad+bad_cipher+Ed25519PrivateKey.from_private_bytes(sp['seed']).sign(signature_input(nonce,aad,bad_cipher))
    assert ref.decrypt(key,nonce,aad,bad_cipher)==bad_plain and ref.verify(sp['public'][-1],signature_input(nonce,aad,bad_cipher),malformed[-64:])
    rb=newroot('secret-ivy003-authack-pipe-');qb=newroot('secret-ivy004-receipt-route-')
    call('receiver','init',qb,endpoint,scope,epoch,slot,H(malformed));call('control','init',rb,anchor,history,rev,pin,scope,epoch,slot,malformed)
    ib=json.loads(call('control','issue',rb));tb=f.freshness('recipient',bytes.fromhex(ib['challenge']));fb=call('owner','offer',rb)
    refusal('valid sender signature and encryption but malformed plaintext schema refused','receiver','prove',qb,endpoint,tb,data=fb,roots=(rb,qb,endpoint))
    now=int(time.time());short=sign_body(Ed25519PrivateKey.from_private_bytes(f.a['seed']),FRESH,freshness_body(workspace=f.a['workspace'],member=receiver,genesis=f.a['genesis'],revision=rev,pin=pin,challenge=ch,issued=now,expiry=now+3))
    assert len(call('receiver','prove',route,endpoint,short,data=frame))==328
    time.sleep(max(0,now+4-time.time()))
    refusal('previously accepted genuine short owner freshness expired at native receiver','receiver','prove',route,endpoint,short,data=frame,roots=(route,endpoint))
    refusal('public hash in fixed-length signature field cannot authorize owner','owner','accept',root,data=raw_proof(ticket,H(wire)*2),roots=(root,))
    refusal('extra bytes after otherwise valid signed proof refused','owner','accept',root,data=p+b'X',roots=(root,))
    refusal('truncated signed proof refused','owner','accept',root,data=p[:-1],roots=(root,))
    # OS pipes directly join three native process stdout/stdin descriptors.
    # No Python oracle or recipient private key participates in this pipeline.
    assert pipeline(root,route,endpoint,ticket,hold=True)is None
    terminal(root,wire,slot,ticket,sig,2)
    check(True,'actual three native process pipeline persisted exact signed receipt and terminal state; owner SIGKILL before success')
    state_after=inv(root);proof_retry=call('receiver','prove',route,endpoint,ticket,data=frame)
    result=json.loads(call('owner','accept',root,data=proof_retry))
    check(result=={'authenticatedTransportAck':True,'duplicate':True,'syntheticOnly':True,'taskAuthority':False} and proof_retry==p and inv(root)==state_after,'cold native receiver proof retry and owner exact ACK no duplicate effect')
    refusal('terminal owner cannot export another fresh wire offer','owner','offer',root,roots=(root,))
    check(f.snapshot()==old and inv(route)==frozen,'all actual recipient operations left provisioned endpoint and route unchanged')
    # Second fresh slot root; successful direct three-process path without kill.
    r3=newroot('secret-ivy003-authack-pipe-');call('control','init',r3,anchor,history,rev,pin,scope,epoch,slot,wire)
    i3=json.loads(call('control','issue',r3));t3=f.freshness('recipient',bytes.fromhex(i3['challenge']));frm3=call('owner','offer',r3)
    p3=call('receiver','prove',route,endpoint,t3,data=frm3)
    result=pipeline(r3,route,endpoint,t3)
    check(result=={'authenticatedTransportAck':True,'duplicate':False,'syntheticOnly':True,'taskAuthority':False},'independent direct native pipe completes nonduplicate exact transport ACK')
    terminal(r3,wire,slot,t3,p3[232:296],2)
    # Genuine owner learns a new local signed predecessor before retry.
    check(f.revoke('worker')==2,'independent native V3 admin produced next signed registry revision')
    f.endpoint('recipient','challenge-receive','1');f.admin_issue('recipient');f.endpoint('recipient','expect');f.refresh()
    check(f.ep['recipient']['requiredRevision']==2 and f.ep['recipient']['installedRevision']==1,'receiver independently observed newer signed floor while history still old')
    refusal('recipient refuses old proof when newer signed floor is locally observed','receiver','prove',route,endpoint,ticket,data=frame,roots=(route,endpoint))
    f.install('recipient')
    check(f.ep['recipient']['installedRevision']==2,'native recipient installed verified next signed history')
    refusal('recipient refuses old owner offer after new history installation','receiver','prove',route,endpoint,ticket,data=frame,roots=(route,endpoint))
    n=f.a['history'][-1];call('control','floor',root,n['revision'],n['pin'],f.a['history_wire'])
    refusal('owner rejects saved old proof after own verified signed floor advance','owner','accept',root,data=p,roots=(root,))
    # Prove no private material is present in any relay or route fixture root.
    for x in (root,r2,r3,route,q2,rb,qb):
        for file in x.iterdir():
            if file.is_file():
                raw=file.read_bytes();assert all(v not in raw for v in [body,bad_plain,*f.private_markers()] if len(v)>=16)
    check(True,'no fixture secrets or message plaintext in any relay or route root')
finally:f.close()
print(json.dumps({'filesystem':fs,'nativeOwnerPipeSha256':a.owner_sha,'nativeReceiverPipeSha256':a.receiver_sha,'processCounts':counts,'assertionGroups':len(labels),'checks':labels,'nativeRecipientVerifiedAndDecrypted':True,'directNativePipeline':True,'exactTerminalReceiptAndQueue':True,'coldRetryNoDuplicate':True,'independentSignedFloorRefusal':True,'noPrivateDataInRelay':True,'taskEffectAuthority':False,'externalNetwork':False,'walletUsed':False,'realProviders':False},sort_keys=True))
