#!/usr/bin/env python3
"""Synthetic eight-slot recipient transport inbox; actual separate native processes."""
import argparse,hashlib,json,os,re,secrets,selectors,signal,struct,subprocess,sys,tempfile,time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey,Ed25519PrivateKey
p=argparse.ArgumentParser()
for k in ('multi','owner','recipient','control','fixture','sealer','qa-dir'):p.add_argument('--'+k,type=Path,required=True)
p.add_argument('--multi-sha',required=True);p.add_argument('--outer',required=True)
a=p.parse_args();assert __debug__
H=lambda x:hashlib.sha256(x).digest()
for path,pin in [(a.multi,a.multi_sha),(a.owner,'558e4859fd9044b505be457a3808d2ca4b680802111ee4e3f82512ad4ac11822'),(a.recipient,'6507781cddfe7cbf90dafad7141c53c01eaa07d3f63942c8e871b462bdb291ef'),(a.control,'c2bac7566ff916e7ead8aa846d6d82bbf1cedabca429ddd900bef1a1afd65025'),(a.fixture,'86e24ca2dcb55485bb5f3480cee07b7d42992e91d7260d1a22abdb942fa02eae'),(a.sealer,'6d6e205794a4f26ab76126ff8b012251ebf46f5c1c4632a5e0e6aa9146c90bdb')]:
    assert path.is_file() and H(path.read_bytes()).hex()==pin
sys.path.insert(0,str(a.qa_dir.resolve()))
from native_gateway_qa import ScopedFixture,assert_isolated
from authority_oracle import payload,receipt_sig_input,freshness_body,sign_body,FRESH
from wire_oracle import signature_input
from reference_kat import Reference
assert_isolated(a.outer)
fd=os.open('/tmp',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
    mid=re.search(r'^mnt_id:\s*(\d+)$',Path(f'/proc/self/fdinfo/{fd}').read_text(),re.M)
    mount=[r for r in Path('/proc/self/mountinfo').read_text().splitlines() if r.split()[0]==mid.group(1)and r.split()[4]=='/tmp']
finally:os.close(fd)
assert len(mount)==1
fs=mount[0].split(' - ',1)[1].split()[0];assert fs in ('ext4','tmpfs')
os.umask(0o077);ENV={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'}
counts=dict(multi=0,owner=0,recipient=0,control=0,sealer=0,pipe=0,recipientSigkill=0);labels=[]
def check(ok,label):assert ok,label;labels.append(label)
def inv(r):
    rows={}
    for f in [r,*sorted(r.iterdir())]:
        s=f.lstat();x=(s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns)
        if f.is_file()and not f.is_symlink():x+=(f.read_bytes(),)
        rows[f.name if f!=r else '.']=x
    return rows
def cmd(kind,mode,*args):
    pre={'multi':'--synthetic-receipt-multi-','owner':'--synthetic-auth-pipe-','recipient':'--synthetic-receipt-route-','control':'--synthetic-auth-ack-'}[kind]
    return [str(getattr(a,kind)),pre+mode,*(x.hex()if isinstance(x,bytes)else str(x)for x in args)]
def call(kind,mode,*args,data=b'',ok=True):
    counts[kind]+=1
    r=subprocess.run(cmd(kind,mode,*args),input=data,capture_output=True,timeout=12,env=ENV)
    assert r.returncode==(0 if ok else 2)and not r.stderr,kind+' '+mode+' unexpected result'
    if not ok:assert not r.stdout
    return r.stdout
def deny(label,kind,mode,*args,data=b'',roots=()):
    before={r:inv(r)for r in roots};call(kind,mode,*args,data=data,ok=False);check(all(inv(r)==v for r,v in before.items()),label)
def nr(pre):return Path(tempfile.mkdtemp(prefix=pre,dir='/tmp'))
def pack(v):return b''.join(struct.pack('<H',slot)+pin for slot,pin in v)
def route_bytes(anchor,scope,epoch,slot,wire):
    b=b'SRARTE01'+anchor+scope+struct.pack('<QH',epoch,slot)+H(wire);return b+H(b)
def receipt_commit(anchor,scope,epoch,slot,wire,spk,rpk,sg,rg,ticket):
    seq,expiry=struct.unpack('<QQ',wire[108:124]);rev=struct.unpack('<Q',ticket[72:80])[0]
    return H(b'SECRET-SRL2-RECEIVER-ACK-REVIEW-V1'+bytes([2])+scope+struct.pack('<QH',epoch,slot)
             +wire[12:28]+anchor[24:56]+anchor[56:88]+wire[60:76]+wire[76:92]+spk+rpk+struct.pack('<QQ',sg,rg)
             +wire[28:44]+wire[44:60]+wire[92:108]+struct.pack('<QBQ',seq,wire[10],expiry)+H(wire)
             +struct.pack('<Q',rev)+ticket[80:112]+H(ticket)+ticket[112:144]+ticket[152:160])
def owner_phase(root,phase):
    b=(root/'relay.authack').read_bytes();assert b[:8]==b'SRAUTH01' and b[314]==phase and H(b[:-32])==b[-32:]
def clock_valid(c):
    assert len(c)==88 and c[:8]==b'SECRTM02' and any(c[8:40])
    vals=(struct.unpack('<QQQ',c[40:64]),struct.unpack('<QQQ',c[64:88]))
    assert all(1577836800*10**9<=x[0]<4102444800*10**9 and 0<x[1]<=x[2] and x[2]-x[1]<=100000000 for x in vals)
    return vals[1]
def parse_ledger(root,expected,anchor,scope,epoch,spk,rpk,sg,rg):
    raw=(root/'transport.inbox').read_bytes()
    assert raw[:8]==b'SRAMIB02' and raw[8:40]==H((root/'transport.roster').read_bytes())and H(raw[:-32])==raw[-32:]
    global_clock=raw[40:128];last=clock_valid(global_clock);count=raw[128];assert count==len(expected) and 1<=count<=8
    pos=129;out={};clocks=[]
    for slot in sorted(expected):
        wire,ticket,offer=expected[slot]
        ident,n=struct.unpack('<HI',raw[pos:pos+6]);pos+=6;assert ident==slot
        b=raw[pos:pos+n];pos+=n
        assert b[:8]==b'SRAIBX01' and b[8:40]==H(route_bytes(anchor,scope,epoch,slot,wire)) and H(b[:-32])==b[-32:]
        cl=b[40:128];vals=clock_valid(cl);clocks.append(cl);assert cl[8:40]==global_clock[8:40] and vals[0]<=last[0] and vals[2]<=last[2]
        z=struct.unpack('<I',b[128:132])[0];assert z==len(offer) and b[132:132+z]==offer
        proof=b[132+z:-32];assert len(proof)==328 and proof[:8]==b'SRARSP01' and proof[8:232]==ticket and H(proof[:-32])==proof[-32:]
        Ed25519PublicKey.from_public_bytes(rpk).verify(proof[232:296],receipt_sig_input(receipt_commit(anchor,scope,epoch,slot,wire,spk,rpk,sg,rg,ticket)))
        out[slot]=(b,proof)
    assert pos==len(raw)-32 and global_clock in clocks
    return raw,out
def clean(ps):
    for q in ps:
        if q.poll()is None:q.kill();q.wait(timeout=5)
        for f in (q.stdin,q.stdout,q.stderr):
            if f and not f.closed:f.close()
def pipeline(owner,root,endpoint,ticket,hold=False,on_hold=None):
    ps=[]
    try:
        first=subprocess.Popen(cmd('owner','offer',owner),stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=ENV);ps.append(first)
        second=subprocess.Popen(cmd('multi','hold'if hold else'commit',root,endpoint,ticket),stdin=first.stdout,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=ENV);ps.append(second);first.stdout.close()
        third=subprocess.Popen(cmd('owner','accept',owner),stdin=second.stdout,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=ENV);ps.append(third);second.stdout.close()
        counts['owner']+=2;counts['multi']+=1;counts['pipe']+=1
        if hold:
            with selectors.DefaultSelector()as sel:
                sel.register(second.stderr,selectors.EVENT_READ);assert sel.select(12)
            assert second.stderr.readline()==b'SECRET_MULTI_INBOX_HELD\n' and second.poll()is None and third.poll()is None
            on_hold()
            second.send_signal(signal.SIGKILL);assert second.wait(timeout=6)==-signal.SIGKILL;counts['recipientSigkill']+=1
            q,e=third.communicate(timeout=10);assert third.returncode==2 and not q and not e and not second.stderr.read()
        else:
            q,e=third.communicate(timeout=10);assert third.returncode==0 and not e and json.loads(q)['duplicate']is False
            assert second.wait(timeout=8)==0 and not second.stderr.read()
        assert first.wait(timeout=8)==0 and not first.stderr.read()
    finally:clean(ps)
f=ScopedFixture(a.outer,mode='runtime',v3_path=a.fixture,v3_pin='86e24ca2dcb55485bb5f3480cee07b7d42992e91d7260d1a22abdb942fa02eae')
try:
    sender,receiver=f.member('sender'),f.member('recipient');sp=f.prov['sender'];rp=f.prov['recipient'];sg=len(sp['public']);rg=len(rp['public']);assert sg==rg==1
    spk,rpk=sp['public'][-1],rp['public'][-1];endpoint=f.roles['recipient'];anchor=(endpoint/'endpoint.anchor').read_bytes()
    scope=H(b'private multi-slot synthetic scope');epoch=44;ref=Reference();key=rp['pairs'][sender,receiver,sg,rg][0]
    bodies=[]
    def seal(msg=None):
        body=payload(1,scopes=3,title='Bounded multi-slot test',brief='Synthetic '+secrets.token_hex(12));bodies.append(body)
        z=subprocess.run([str(a.sealer),str(f.roles['sender']),receiver.hex(),secrets.token_bytes(16).hex(),(msg or secrets.token_bytes(16)).hex(),'00'*16,'1',str(int(time.time())+250),body.hex()],capture_output=True,timeout=12,env=ENV);counts['sealer']+=1
        assert z.returncode==0 and not z.stderr;w=bytes.fromhex(z.stdout.decode().strip());aad=w[:152];n=aad[124:148];c=w[152:-64]
        assert ref.verify(spk,signature_input(n,aad,c),w[-64:])and ref.decrypt(key,n,aad,c)==body and body not in w
        return w,body
    # Eight distinct valid native encrypted frames; exact capacity exercise.
    slots=[1,8,9,11,42,101,512,1024];wires={s:seal()[0]for s in slots}
    check(len({w[44:60]for w in wires.values()})==8 and len({w[124:148]for w in wires.values()})==8,'eight native sender-sealed independent messages and unique nonces')
    roots=[]
    def roster(pairs,scope0=scope,epoch0=epoch,ok=True,label=None):
        r=nr('secret-ivy004-receipt-multi-');roots.append(r)
        arg=pack(pairs)
        if ok:
            call('multi','init',r,endpoint,scope0,epoch0,arg)
            x=b'SRAMRC02'+anchor+scope0+struct.pack('<QB',epoch0,len(pairs))+arg
            assert (r/'transport.roster').read_bytes()==x+H(x) and not (r/'transport.inbox').exists()
        else:
            deny((label or 'invalid roster')+' rejected before durable lock', 'multi','init',r,endpoint,scope0,epoch0,arg,roots=(r,endpoint))
        return r
    def owner(slot,w,scope0=scope,epoch0=epoch):
        root=nr('secret-ivy003-authack-multi-');roots.append(root)
        row=f.a['history'][-1]
        call('control','init',root,anchor,f.a['history_wire'],row['revision'],row['pin'],scope0,epoch0,slot,w)
        issue=json.loads(call('control','issue',root));ticket=f.freshness('recipient',bytes.fromhex(issue['challenge']))
        offer=call('owner','offer',root);assert offer[142:-32]==w and H(offer[:-32])==offer[-32:]
        return root,ticket,offer
    def prior_valid(slot,w,ticket,offer,scope0=scope,epoch0=epoch):
        route=nr('secret-ivy004-receipt-route-');roots.append(route)
        call('recipient','init',route,endpoint,scope0,epoch0,slot,H(w))
        q=call('recipient','prove',route,endpoint,ticket,data=offer);assert len(q)==328
        Ed25519PublicKey.from_public_bytes(rpk).verify(q[232:296],receipt_sig_input(receipt_commit(anchor,scope0,epoch0,slot,w,spk,rpk,sg,rg,ticket)))
    pairs=[(s,H(wires[s]))for s in slots]
    roster(pairs+[(1024,H(b'other'))],ok=False,label="nine-slot roster exceeds cap")
    roster([(1,H(wires[1])),(1,H(wires[8]))],ok=False,label="duplicate roster slot")
    roster([(1,H(wires[1])),(8,H(wires[1]))],ok=False,label="duplicate roster ciphertext pin")
    roster(list(reversed(pairs)),ok=False,label="noncanonical reversed roster")
    roster([(0,H(wires[1]))],ok=False,label="slot zero")
    roster([(1025,H(wires[1]))],ok=False,label="slot beyond 1024")
    root=roster(pairs)
    deny('fixed roster cannot be rewritten after bootstrap','multi','init',root,endpoint,scope,epoch,pack(pairs),roots=(root,endpoint))
    pristine=f.snapshot();exp={};by_slot={}
    for slot in [101,1,512,8,1024,9,11,42]:
        w=wires[slot];own,ticket,offer=owner(slot,w);by_slot[slot]=(own,ticket,offer);exp[slot]=(w,ticket,offer)
        if slot==512:
            old=inv(own)
            def during():
                parse_ledger(root,exp,anchor,scope,epoch,spk,rpk,sg,rg)
                assert inv(own)==old
            pipeline(own,root,endpoint,ticket,True,during);owner_phase(own,1)
            img,rows=parse_ledger(root,exp,anchor,scope,epoch,spk,rpk,sg,rg)
            before=inv(root);pipeline(own,root,endpoint,ticket)
            check(inv(root)==before and owner_phase(own,2)is None,'actual recipient SIGKILL after third out-of-order slot commit; cold direct pipeline exact retry no write')
        else:
            pipeline(own,root,endpoint,ticket);owner_phase(own,2)
        _,rows=parse_ledger(root,exp,anchor,scope,epoch,spk,rpk,sg,rg)
        check(len(rows)==len(exp),'canonical sorted retained independent slot count '+str(len(exp)))
    raw,rows=parse_ledger(root,exp,anchor,scope,epoch,spk,rpk,sg,rg);full=inv(root)
    for slot,(o,t,of)in by_slot.items():assert call('multi','commit',root,endpoint,t,data=of)==rows[slot][1]
    check(inv(root)==full,'all eight exact signed receiver receipt retries reopen one atomic ledger unchanged')
    extra=seal()[0];o,t,of=owner(99,extra);deny('ninth unprovisioned slot cannot append at exact roster capacity','multi','commit',root,endpoint,t,data=of,roots=(root,endpoint,o))
    o,t,of=owner(1,wires[1],H(b'wrong scope'));deny('wrong independently configured owner scope refused','multi','commit',root,endpoint,t,data=of,roots=(root,endpoint,o))
    o,t,of=owner(1,wires[1],scope,epoch+1);deny('wrong independently configured owner epoch refused','multi','commit',root,endpoint,t,data=of,roots=(root,endpoint,o))
    o,t,of=owner(1,extra);deny('different genuine encrypted wire cannot use an independently pinned occupied slot','multi','commit',root,endpoint,t,data=of,roots=(root,endpoint,o))
    o,t,of=owner(1,wires[1]);prior_valid(1,wires[1],t,of)
    deny('new independently valid owner challenge for committed slot cannot replace exact receipt','multi','commit',root,endpoint,t,data=of,roots=(root,endpoint,o))
    check(f.snapshot()==pristine,'eight-slot recipient operations leave actual provisioned endpoint roots byte-identical')

    # Separate bounded route with cryptographically valid replay coordinates.
    base,b1=seal();replay_msg,_=seal(base[44:60]);other,b2=seal()
    aad=bytearray(other[:152]);aad[124:148]=base[124:148];aad=bytes(aad);nonce=aad[124:148]
    cipher=ref.encrypt(key,nonce,aad,b2);replay_nonce=aad+cipher+Ed25519PrivateKey.from_private_bytes(sp['seed']).sign(signature_input(nonce,aad,cipher))
    assert base[44:60]==replay_msg[44:60] and base[124:148]!=replay_msg[124:148] and base[44:60]!=replay_nonce[44:60] and base[124:148]==replay_nonce[124:148]
    assert ref.verify(spk,signature_input(nonce,aad,cipher),replay_nonce[-64:])and ref.decrypt(key,nonce,aad,cipher)==b2
    fresh=seal()[0]
    r2=roster([(2,H(base)),(3,H(replay_msg)),(4,H(replay_nonce)),(5,H(fresh))])
    o2,t2,of2=owner(2,base);pipe2={2:(base,t2,of2)};pipeline(o2,r2,endpoint,t2)
    before,first_rows=parse_ledger(r2,pipe2,anchor,scope,epoch,spk,rpk,sg,rg);prior_rows=inv(r2)
    for sl,w,lab in [(3,replay_msg,'same sender/message ID at other pinned slot'),(4,replay_nonce,'same sender/nonce at other pinned slot')]:
        oo,tt,ff=owner(sl,w);prior_valid(sl,w,tt,ff)
        deny('genuine verified '+lab+' refuses cross-slot replay','multi','commit',r2,endpoint,tt,data=ff,roots=(r2,endpoint,oo))
    check(inv(r2)==prior_rows,'replay identifiers are derived from exact retained wire, no extra mutable replay index')

    # Valid new independent slot must refuse if older retained signature is
    # corrupted, even if both unkeyed image checksums are regenerated.
    oo,tt,ff=owner(5,fresh);p2=r2/'transport.inbox'
    oldrow=first_rows[2][0];n=len(of2);at=132+n
    proof=bytearray(oldrow[at:-32]);proof[232]^=1;proof=bytes(proof[:-32])+H(bytes(proof[:-32]))
    changed=oldrow[:at]+proof;changed+=H(changed)
    forged=before[:135]+changed;forged+=H(forged);assert len(forged)==len(before)
    p2.write_bytes(forged)
    deny('cryptographically invalid retained receipt with recomputed hashes blocks new independent append','multi','commit',r2,endpoint,tt,data=ff,roots=(r2,endpoint,oo))
    p2.write_bytes(before)
    # New independently signed registry revision, old historical receipts
    # remain verifiable but cannot release stale authorization. A new slot
    # under the new correct signed floor can be appended without losing old.
    assert f.revoke('worker')==2
    f.endpoint('recipient','challenge-receive','1');f.admin_issue('recipient');f.endpoint('recipient','expect');f.refresh()
    deny('independent newer observed signed floor refuses any receipt before install','multi','commit',r2,endpoint,t2,data=of2,roots=(r2,endpoint))
    f.install('recipient');assert f.ep['recipient']['installedRevision']==2
    deny('old slot receipt cannot be released as current after new history install','multi','commit',r2,endpoint,t2,data=of2,roots=(r2,endpoint))
    oo2,tt2,ff2=owner(5,fresh);assert int.from_bytes(tt2[72:80],'little')==2
    pipe2[5]=(fresh,tt2,ff2);pipeline(oo2,r2,endpoint,tt2)
    _,final_rows=parse_ledger(r2,pipe2,anchor,scope,epoch,spk,rpk,sg,rg)
    check(final_rows[2]==first_rows[2] and len(final_rows)==2,'new signed revision accepts new independent slot preserving exact old historically verified receipt and replay IDs')
    deny('old signed receipt remains historical after fresh independent append','multi','commit',r2,endpoint,t2,data=of2,roots=(r2,endpoint))
    after=inv(r2);check(call('multi','commit',r2,endpoint,tt2,data=ff2)==final_rows[5][1] and inv(r2)==after,'new current-floor slot exact cold retry after mixed-historical ledger remains idempotent')
    # Historical receipt expiry is not deletion or new current authority.
    wa,_=seal();wb,_=seal();r3=roster([(6,H(wa)),(7,H(wb))])
    oa,unused,fa=owner(6,wa);row=f.a['history'][-1];n=int(time.time())
    short=sign_body(Ed25519PrivateKey.from_private_bytes(f.a['seed']),FRESH,freshness_body(workspace=f.a['workspace'],member=receiver,genesis=f.a['genesis'],revision=row['revision'],pin=row['pin'],challenge=fa[66:98],issued=n,expiry=n+3))
    p3={6:(wa,short,fa)};pipeline(oa,r3,endpoint,short);_,old3=parse_ledger(r3,p3,anchor,scope,epoch,spk,rpk,sg,rg)
    time.sleep(max(0,n+4-time.time()))
    deny('expired exact historical receipt cannot be released as current','multi','commit',r3,endpoint,short,data=fa,roots=(r3,endpoint))
    ob,tb,fb=owner(7,wb);p3[7]=(wb,tb,fb);pipeline(ob,r3,endpoint,tb);_,new3=parse_ledger(r3,p3,anchor,scope,epoch,spk,rpk,sg,rg)
    check(new3[6]==old3[6],'expired but historically authenticated retained receipt does not block genuine independent new slot')
    for x in roots:
        for file in x.iterdir():
            if file.is_file():
                d=file.read_bytes();assert all(v not in d for v in [*bodies,*f.private_markers()]if len(v)>=16)
    check(True,'no real private material or synthetic message plaintext in any owner, proof or multi-inbox root')
finally:f.close()
print(json.dumps({'filesystem':fs,'nativeMultiSha256':a.multi_sha,'assertionGroups':len(labels),'checks':labels,'processCounts':counts,'maxProvisionedSlots':8,'fullEightAccepted':True,'crossSlotMessageAndNonceReplayRefused':True,'retainedProofsVerifiedHistorically':True,'atomicMultiSlotImage':True,'taskEffectAuthority':False,'externalNetwork':False,'walletUsed':False,'realProviders':False},sort_keys=True))
