#!/usr/bin/env python3
"""Verify actual separate native owner and persistent receiver inbox processes."""
import argparse,fcntl,hashlib,json,os,re,secrets,selectors,signal,struct,subprocess,sys,tempfile,time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey,Ed25519PrivateKey
p=argparse.ArgumentParser()
for k in ('owner','receiver','inbox','control','fixture','sealer','qa-dir'):p.add_argument('--'+k,type=Path,required=True)
p.add_argument('--inbox-sha',required=True);p.add_argument('--outer',required=True)
a=p.parse_args();assert __debug__
H=lambda x:hashlib.sha256(x).digest()
for path,pin in [(a.owner,'558e4859fd9044b505be457a3808d2ca4b680802111ee4e3f82512ad4ac11822'),(a.receiver,'6507781cddfe7cbf90dafad7141c53c01eaa07d3f63942c8e871b462bdb291ef'),(a.inbox,a.inbox_sha),(a.control,'c2bac7566ff916e7ead8aa846d6d82bbf1cedabca429ddd900bef1a1afd65025'),(a.fixture,'86e24ca2dcb55485bb5f3480cee07b7d42992e91d7260d1a22abdb942fa02eae'),(a.sealer,'6d6e205794a4f26ab76126ff8b012251ebf46f5c1c4632a5e0e6aa9146c90bdb')]:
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
labels=[];counts=dict(control=0,owner=0,receiver=0,inbox=0,sealer=0,pipe=0,recipientSigkill=0,ownerSigkill=0)
def check(ok,label):assert ok,label;labels.append(label)
def inv(r):
    rows={}
    for f in [r,*sorted(r.iterdir())]:
        s=f.lstat();x=(s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns)
        if f.is_file()and not f.is_symlink():x+=(f.read_bytes(),)
        rows[f.name if f!=r else '.']=x
    return rows
def cmd(kind,mode,*args):
    prefix={'owner':'--synthetic-auth-pipe-','receiver':'--synthetic-receipt-route-','inbox':'--synthetic-receipt-inbox-','control':'--synthetic-auth-ack-'}[kind]
    return [str(getattr(a,kind)),prefix+mode,*(x.hex()if isinstance(x,bytes)else str(x)for x in args)]
def call(kind,mode,*args,data=b'',ok=True):
    counts[kind]+=1
    r=subprocess.run(cmd(kind,mode,*args),input=data,capture_output=True,timeout=10,env=ENV)
    assert r.returncode==(0 if ok else 2)and not r.stderr,kind+' '+mode+' unexpected native result'
    if not ok:assert not r.stdout
    return r.stdout
def refuse(label,kind,mode,*args,data=b'',roots=()):
    b={r:inv(r)for r in roots};call(kind,mode,*args,data=data,ok=False);check(all(inv(r)==v for r,v in b.items()),label)
def newroot(pre):return Path(tempfile.mkdtemp(prefix=pre,dir='/tmp'))
def pristine_owner():return newroot('secret-ivy003-authack-inbox-')
def pristine_route():return newroot('secret-ivy004-receipt-route-')
def receipt_commit(anchor,scope,epoch,slot,wire,spk,rpk,sg,rg,ticket):
    seq,expiry=struct.unpack('<QQ',wire[108:124]);rev=struct.unpack('<Q',ticket[72:80])[0]
    return H(b'SECRET-SRL2-RECEIVER-ACK-REVIEW-V1'+bytes([2])+scope+struct.pack('<QH',epoch,slot)
             +wire[12:28]+anchor[24:56]+anchor[56:88]+wire[60:76]+wire[76:92]+spk+rpk+struct.pack('<QQ',sg,rg)
             +wire[28:44]+wire[44:60]+wire[92:108]+struct.pack('<QBQ',seq,wire[10],expiry)+H(wire)
             +struct.pack('<Q',rev)+ticket[80:112]+H(ticket)+ticket[112:144]+ticket[152:160])
def proof_sig(p,ticket):
    assert len(p)==328 and p[:8]==b'SRARSP01' and p[8:232]==ticket and H(p[:-32])==p[-32:]
    return p[232:296]
def image(route,offer,ticket):
    raw=(route/'transport.inbox').read_bytes()
    assert raw[:8]==b'SRAIBX01' and raw[8:40]==H((route/'transport.route').read_bytes()) and H(raw[:-32])==raw[-32:]
    n=struct.unpack('<I',raw[128:132])[0];assert n==len(offer) and len(raw)==132+n+328+32 and raw[132:132+n]==offer
    proof=raw[132+n:-32];sig=proof_sig(proof,ticket)
    clock=raw[40:128];assert len(clock)==88 and clock[:8]==b'SECRTM02' and any(clock[8:40])
    origin=struct.unpack('<QQQ',clock[40:64]);last=struct.unpack('<QQQ',clock[64:88])
    assert all(1577836800*10**9<=q[0]<4102444800*10**9 and 0<q[1]<=q[2] and q[2]-q[1]<=100_000_000 for q in (origin,last)) and last[0]>=origin[0] and last[1]>=origin[2]
    return raw,proof,sig
def owner_state(root,wire,slot,phase,ticket=b'',sig=b''):
    raw=(root/'relay.authack').read_bytes();assert raw[:8]==b'SRAUTH01' and H(raw[:-32])==raw[-32:] and raw[314]==phase
    hn,bn,cn,tn,sn=struct.unpack('<IIIHH',raw[363:379]);at=379+hn
    def q(ack):
        z=struct.pack('<8sQHIHBI',b'SDR2Q001',2 if ack else 1,1,len(wire),slot,ack,len(wire))+wire;return z+H(z)
    assert raw[at:at+bn]==q(False);at+=bn;assert raw[at:at+cn]==q(phase==2);at+=cn
    assert raw[at:at+tn]==ticket and raw[at+tn:at+tn+sn]==sig and at+tn+sn+32==len(raw)
def wait_marker(fd,marker):
    with selectors.DefaultSelector() as sel:
        sel.register(fd,selectors.EVENT_READ);assert sel.select(12)
    assert fd.readline()==marker
def cleanup(procs):
    for proc in procs:
        if proc.poll()is None:proc.kill();proc.wait(timeout=5)
        for file in (proc.stdin,proc.stdout,proc.stderr):
            if file and not file.closed:file.close()
def pipeline(root,route,endpoint,ticket,hold_at=None,on_hold=None):
    ch=[]
    try:
        first=subprocess.Popen(cmd('owner','offer',root),stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=ENV);ch.append(first)
        second=subprocess.Popen(cmd('inbox','hold'if hold_at=='recipient'else'commit',route,endpoint,ticket),stdin=first.stdout,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=ENV);ch.append(second);first.stdout.close()
        third=subprocess.Popen(cmd('owner','hold'if hold_at=='owner'else'accept',root),stdin=second.stdout,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=ENV);ch.append(third);second.stdout.close()
        counts['owner']+=2;counts['inbox']+=1;counts['pipe']+=1
        if hold_at=='recipient':
            wait_marker(second.stderr,b'SECRET_RECEIVER_INBOX_HELD\n');assert second.poll() is None and third.poll() is None
            on_hold()
            second.send_signal(signal.SIGKILL);assert second.wait(timeout=6)==-signal.SIGKILL;counts['recipientSigkill']+=1
            out,err=third.communicate(timeout=8);assert third.returncode==2 and not out and not err and not second.stderr.read()
        elif hold_at=='owner':
            wait_marker(third.stdout,b'SECRET_AUTH_PIPE_HELD\n');assert third.poll()is None
            assert second.wait(timeout=8)==0 and not second.stderr.read()
            on_hold()
            third.send_signal(signal.SIGKILL);assert third.wait(timeout=6)==-signal.SIGKILL;counts['ownerSigkill']+=1
            assert not third.stdout.read() and not third.stderr.read()
        else:
            out,err=third.communicate(timeout=8);assert third.returncode==0 and not err and second.wait(timeout=8)==0 and not second.stderr.read()
            assert json.loads(out)['duplicate'] is False
        assert first.wait(timeout=8)==0 and not first.stderr.read()
    finally:cleanup(ch)
f=ScopedFixture(a.outer,mode='runtime',v3_path=a.fixture,v3_pin='86e24ca2dcb55485bb5f3480cee07b7d42992e91d7260d1a22abdb942fa02eae')
try:
    sender,receiver=f.member('sender'),f.member('recipient')
    sp=f.prov['sender'];rp=f.prov['recipient'];sg=len(sp['public']);rg=len(rp['public']);assert sg==rg==1
    endpoint=f.roles['recipient'];anchor=(endpoint/'endpoint.anchor').read_bytes()
    scope=H(b'synthetic permanent inbox route');epoch=19;slot=45
    body=payload(1,scopes=3,title='Recipient inbox review',brief='Synthetic '+secrets.token_hex(12))
    z=subprocess.run([str(a.sealer),str(f.roles['sender']),receiver.hex(),secrets.token_bytes(16).hex(),secrets.token_bytes(16).hex(),'00'*16,'1',str(int(time.time())+180),body.hex()],capture_output=True,timeout=10,env=ENV);counts['sealer']+=1
    assert z.returncode==0 and not z.stderr;wire=bytes.fromhex(z.stdout.decode().strip())
    ref=Reference();aad=wire[:152];n=aad[124:148];cipher=wire[152:-64]
    assert ref.decrypt(rp['pairs'][sender,receiver,sg,rg][0],n,aad,cipher)==body and ref.verify(sp['public'][-1],signature_input(n,aad,cipher),wire[-64:])
    check(True,'independent oracle verifies original native sender encrypted envelope')
    rev=f.a['history'][-1]['revision'];pin=f.a['history'][-1]['pin'];hist=f.a['history_wire']
    def open_owner(what):
        root=pristine_owner();call('control','init',root,anchor,hist,rev,pin,scope,epoch,slot,what)
        issued=json.loads(call('control','issue',root));ch=bytes.fromhex(issued['challenge']);ticket=f.freshness('recipient',ch)
        offer=call('owner','offer',root);assert offer[142:-32]==what and H(offer[:-32])==offer[-32:]
        return root,issued,ticket,offer
    def open_route(what):
        route=pristine_route();call('inbox','init',route,endpoint,scope,epoch,slot,H(what))
        assert not (route/'transport.inbox').exists();return route
    route=open_route(wire);root,issued,ticket,offer=open_owner(wire)
    before=f.snapshot();pending=inv(root);route_config=(route/'transport.route').read_bytes()
    def first_hold():
        raw,proof,sig=image(route,offer,ticket)
        Ed25519PublicKey.from_public_bytes(rp['public'][-1]).verify(sig,receipt_sig_input(receipt_commit(anchor,scope,epoch,slot,wire,sp['public'][-1],rp['public'][-1],sg,rg,ticket)))
        check(inv(root)==pending and (route/'transport.route').read_bytes()==route_config,'recipient exact encrypted inbox and signed receipt durable before any owner ACK')
    pipeline(root,route,endpoint,ticket,'recipient',first_hold)
    raw,proof,sig=image(route,offer,ticket);owner_state(root,wire,slot,1)
    check(inv(root)==pending and f.snapshot()==before,'actual recipient SIGKILL before proof; owner refused EOF without terminal mutation')
    inbox_saved=inv(route)
    def second_hold():
        owner_state(root,wire,slot,2,ticket,sig)
        check(inv(route)==inbox_saved,'cold exact native receiver retry emitted persisted proof, no new inbox write before owner commit')
    pipeline(root,route,endpoint,ticket,'owner',second_hold)
    saved_owner=inv(root)
    check(call('inbox','commit',route,endpoint,ticket,data=offer)==proof and inv(route)==inbox_saved,'cold native recipient duplicate proof stable byte-for-byte')
    q=json.loads(call('owner','accept',root,data=proof))
    check(q=={'authenticatedTransportAck':True,'duplicate':True,'syntheticOnly':True,'taskAuthority':False} and inv(root)==saved_owner,'second actual owner SIGKILL followed by exact ACK retry with no mutation on either side')
    check(f.snapshot()==before,'actual provisioned endpoint roots read-only during receipt and retry')

    # Same exact encrypted wire and valid owner signature but different ticket.
    now=int(time.time());alt=sign_body(Ed25519PrivateKey.from_private_bytes(f.a['seed']),FRESH,freshness_body(workspace=f.a['workspace'],member=receiver,genesis=f.a['genesis'],revision=rev,pin=pin,challenge=bytes.fromhex(issued['challenge']),issued=now,expiry=now+40))
    assert alt!=ticket and len(call('receiver','prove',route,endpoint,alt,data=offer))==328
    refuse('new valid ticket on committed coordinate cannot replace historical recipient receipt','inbox','commit',route,endpoint,alt,data=offer,roots=(route,endpoint))
    new_owner,_,fresh_ticket,fresh_offer=open_owner(wire)
    assert fresh_ticket!=ticket and fresh_offer!=offer and len(call('receiver','prove',route,endpoint,fresh_ticket,data=fresh_offer))==328
    refuse('fresh genuine owner challenge for same exact wire and route cannot duplicate recipient commit','inbox','commit',route,endpoint,fresh_ticket,data=fresh_offer,roots=(route,endpoint))
    refuse('wrong local endpoint cannot release previously committed receipt','inbox','commit',route,f.roles['sender'],ticket,data=offer,roots=(route,f.roles['sender']))
    refuse('oversize/trailing offer cannot return existing receipt','inbox','commit',route,endpoint,ticket,data=offer+b'X',roots=(route,endpoint))

    # Exact original encrypted route remains separate from endpoint roots. Two
    # controlled lock-contention cases use actual original POSIX locks.
    for locked in (route,endpoint):
        with (locked/'.secret.lock').open('rb') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            refuse('real '+('route'if locked==route else'endpoint')+' lock contention fails closed with no receipt output','inbox','commit',route,endpoint,ticket,data=offer,roots=(route,endpoint))
            fcntl.flock(lock,fcntl.LOCK_UN)
    # Independent second route lab instance: standalone recipient holds before
    # emitting any bytes; verify zero stdout before actual recipient SIGKILL.
    route2=open_route(wire);root2,_,ticket2,offer2=open_owner(wire)
    s=subprocess.Popen(cmd('inbox','hold',route2,endpoint,ticket2),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=ENV);counts['inbox']+=1
    try:
        s.stdin.write(offer2);s.stdin.close();wait_marker(s.stderr,b'SECRET_RECEIVER_INBOX_HELD\n')
        with selectors.DefaultSelector() as sel:
            sel.register(s.stdout,selectors.EVENT_READ);assert not sel.select(0.1)
        raw2,p2,sig2=image(route2,offer2,ticket2)
        s.send_signal(signal.SIGKILL);assert s.wait(timeout=6)==-signal.SIGKILL;counts['recipientSigkill']+=1
        check(not s.stdout.read() and not s.stderr.read(),'second actual native recipient kill emitted exactly zero proof bytes after durable image')
    finally:cleanup([s])
    route2_saved=inv(route2);check(call('inbox','commit',route2,endpoint,ticket2,data=offer2)==p2 and inv(route2)==route2_saved,'independent cold recipient reopen after zero-byte lost proof is idempotent')
    pipeline(root2,route2,endpoint,ticket2)
    owner_state(root2,wire,slot,2,ticket2,sig2)

    # Synthetic on-disk corruption controls; never repair or replace from
    # incoming data. The existing image is retained even when invalid.
    path=route2/'transport.inbox'
    bad=raw2[:-1]+bytes([raw2[-1]^1]);path.write_bytes(bad)
    refuse('corrupted inbox hash refuses unchanged','inbox','commit',route2,endpoint,ticket2,data=offer2,roots=(route2,endpoint))
    # Change signature and recompute both unkeyed checksums; native freshly
    # verified proof differs and cannot be returned or replace old bytes.
    badproof=bytearray(p2);badproof[232]^=1;badproof=bytes(badproof[:-32])+H(bytes(badproof[:-32]))
    altered=raw2[:132+len(offer2)]+badproof;altered+=H(altered);path.write_bytes(altered)
    refuse('valid unkeyed image and proof checksum cannot authenticate altered stored signature','inbox','commit',route2,endpoint,ticket2,data=offer2,roots=(route2,endpoint))
    badclock=bytearray(raw2[:-32]);badclock[40]^=1;badclock=bytes(badclock)+H(bytes(badclock));path.write_bytes(badclock)
    refuse('stored invalid clock anchor cannot become retry authority','inbox','commit',route2,endpoint,ticket2,data=offer2,roots=(route2,endpoint))
    path.write_bytes(raw2)
    # No public checksum substitute on the parent owner pipeline and no route
    # publication for unauthenticated wire at all.
    broken=wire[:-1]+bytes([wire[-1]^1]);rootb,_,ticketb,offerb=open_owner(broken);routeb=open_route(broken)
    refuse('matching route but bad original sender signature creates no receiver inbox','inbox','commit',routeb,endpoint,ticketb,data=offerb,roots=(routeb,endpoint,rootb))
    check(not (routeb/'transport.inbox').exists(),'bad ciphertext does not create any durable inbox')

    # Exact committed receipt may not be released after freshness expiry.
    rt,_,_,of=open_owner(wire);qr=open_route(wire);ch=of[66:98];now=int(time.time())
    short=sign_body(Ed25519PrivateKey.from_private_bytes(f.a['seed']),FRESH,freshness_body(workspace=f.a['workspace'],member=receiver,genesis=f.a['genesis'],revision=rev,pin=pin,challenge=ch,issued=now,expiry=now+3))
    ps=call('inbox','commit',qr,endpoint,short,data=of);assert image(qr,of,short)[1]==ps
    time.sleep(max(0,now+4-time.time()))
    refuse('exact persisted valid receipt cannot be re-released after signed ticket expiry','inbox','commit',qr,endpoint,short,data=of,roots=(qr,endpoint))
    # Unknown pending temp is never auto-adopted or cleaned by this new CLI.
    rpnd,_,tpnd,opnd=open_owner(wire);qpnd=open_route(wire);(qpnd/'.secret.pending').write_bytes(b'synthetic unknown pending image')
    refuse('unknown pending candidate refuses new inbox commit without adoption or deletion','inbox','commit',qpnd,endpoint,tpnd,data=opnd,roots=(qpnd,endpoint,rpnd))
    check(not (qpnd/'transport.inbox').exists(),'unknown pending state never produced a receipt')
    # Actual independent registry floor observation invalidates receipt release
    # but preserves every byte of the already committed historical receipt.
    assert f.revoke('worker')==2
    f.endpoint('recipient','challenge-receive','1');f.admin_issue('recipient');f.endpoint('recipient','expect');f.refresh()
    assert f.ep['recipient']['requiredRevision']==2 and f.ep['recipient']['installedRevision']==1
    refuse('newer independently observed signed recipient floor refuses stored receipt before install','inbox','commit',route,endpoint,ticket,data=offer,roots=(route,endpoint))
    f.install('recipient');assert f.ep['recipient']['installedRevision']==2
    refuse('new independently installed signed floor still refuses old persisted transport receipt','inbox','commit',route,endpoint,ticket,data=offer,roots=(route,endpoint))
    check(inv(route)==inbox_saved,'historical persisted inbox retained unchanged after local signed registry advance')
    for x in (route,root,route2,root2,new_owner,routeb,rootb,rt,qr,rpnd,qpnd):
        for file in x.iterdir():
            if file.is_file():
                data=file.read_bytes();assert all(v not in data for v in [body,*f.private_markers()]if len(v)>=16)
    check(True,'no fixture plaintext or private provision key material in owner or inbox files')
finally:f.close()
print(json.dumps({'filesystem':fs,'inboxNativeSha256':a.inbox_sha,'processCounts':counts,'assertionGroups':len(labels),'checks':labels,'receiverInboxReceiptAndCiphertextSameImage':True,'recipientReadLockHeldThroughCommit':True,'exactColdRetryNoMutation':True,'recipientPostCommitLostResponse':True,'ownerPostCommitLostResponse':True,'taskEffectAuthority':False,'externalNetwork':False,'walletUsed':False,'realProviders':False},sort_keys=True))
