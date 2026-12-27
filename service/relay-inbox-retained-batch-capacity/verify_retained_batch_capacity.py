#!/usr/bin/env python3
"""Native read-only receipt inventory/query against exact synthetic multi-inbox."""
import argparse,fcntl,hashlib,json,os,re,secrets,struct,subprocess,sys,tempfile,time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
p=argparse.ArgumentParser()
for k in ('query','multi','owner','control','fixture','sealer','qa-dir'):p.add_argument('--'+k,type=Path,required=True)
p.add_argument('--query-sha',required=True);p.add_argument('--outer',required=True)
a=p.parse_args();assert __debug__
H=lambda x:hashlib.sha256(x).digest();hx=lambda x:H(x).hex()
for path,pin in [(a.query,a.query_sha),(a.multi,'fb8a082edc67ff83db6251c947db9bb7f7503e6c3c8c3123e38d342c44777143'),(a.owner,'558e4859fd9044b505be457a3808d2ca4b680802111ee4e3f82512ad4ac11822'),(a.control,'c2bac7566ff916e7ead8aa846d6d82bbf1cedabca429ddd900bef1a1afd65025'),(a.fixture,'86e24ca2dcb55485bb5f3480cee07b7d42992e91d7260d1a22abdb942fa02eae'),(a.sealer,'6d6e205794a4f26ab76126ff8b012251ebf46f5c1c4632a5e0e6aa9146c90bdb')]:
    assert path.is_file()and hx(path.read_bytes())==pin
sys.path.insert(0,str(a.qa_dir.resolve()))
from native_gateway_qa import ScopedFixture,assert_isolated
from authority_oracle import payload,freshness_body,sign_body,FRESH
assert_isolated(a.outer)
fd=os.open('/tmp',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:
    mid=re.search(r'^mnt_id:\s*(\d+)$',Path(f'/proc/self/fdinfo/{fd}').read_text(),re.M)
    mount=[r for r in Path('/proc/self/mountinfo').read_text().splitlines() if r.split()[0]==mid.group(1)and r.split()[4]=='/tmp']
finally:os.close(fd)
assert len(mount)==1
fs=mount[0].split(' - ',1)[1].split()[0];assert fs in ('ext4','tmpfs')
os.umask(0o077);ENV={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'}
counts=dict(query=0,multi=0,owner=0,control=0,sealer=0);labels=[];outputs=[]
selected_counts=dict(success=0,refused=0)
selected_outputs=[]
batch_counts=dict(success=0,refused=0)
batch_outputs=[];batch_private_markers=[]
def check(ok,name):assert ok,name;labels.append(name)
def inv(r):
    rows={}
    for f in [r,*sorted(r.iterdir())]:
        s=f.lstat();x=(s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns)
        if f.is_file()and not f.is_symlink():x+=(f.read_bytes(),)
        rows[f.name if f!=r else '.']=x
    return rows
def cmd(kind,mode,*args):
    pre={'query':'--synthetic-receipt-query-','multi':'--synthetic-receipt-multi-','owner':'--synthetic-auth-pipe-','control':'--synthetic-auth-ack-'}[kind]
    return [str(getattr(a,kind)),pre+mode,*(x.hex()if isinstance(x,bytes)else str(x)for x in args)]
def call(kind,mode,*args,data=b'',ok=True):
    counts[kind]+=1
    batch=kind=='query' and mode=='selected-transport-batch'
    selected=kind=='query' and mode.startswith('selected-') and not batch
    if batch:batch_counts['success' if ok else 'refused']+=1
    if selected:selected_counts['success' if ok else 'refused']+=1
    r=subprocess.run(cmd(kind,mode,*args),input=data,capture_output=True,timeout=12,env=ENV)
    assert r.returncode==(0 if ok else 2)and not r.stderr,kind+' '+mode+' unexpected native result'
    if not ok:assert not r.stdout
    if kind=='query' and ok:
        assert len(r.stdout)<32768 and r.stdout.endswith(b'\n');outputs.append(r.stdout)
        if selected:selected_outputs.append(r.stdout)
        if batch:batch_outputs.append(r.stdout)
        return json.loads(r.stdout)
    return r.stdout
def deny(label,kind,mode,*args,roots=()):
    before={r:inv(r)for r in roots};call(kind,mode,*args,ok=False);check(all(inv(r)==v for r,v in before.items()),label)
def nr(pre):return Path(tempfile.mkdtemp(prefix=pre,dir='/tmp'))
def num(raw,off,n):return int.from_bytes(raw[off:off+n],'little')
def disk_rows(root):
    path=root/'transport.inbox'
    if not path.exists():return None,{}
    raw=path.read_bytes();assert raw[:8]==b'SRAMIB02' and H(raw[:-32])==raw[-32:]
    pos=129;rows={}
    for _ in range(raw[128]):
        slot,n=struct.unpack('<HI',raw[pos:pos+6]);pos+=6;row=raw[pos:pos+n];pos+=n
        assert row[:8]==b'SRAIBX01' and H(row[:-32])==row[-32:]
        rows[slot]=row
    assert pos==len(raw)-32;return raw,rows
def row_expected(slot,row,scope,rev,pin,observed_at):
    clock=row[40:128];assert clock[:8]==b'SECRTM02'
    l=num(row,128,4);offer=row[132:132+l];proof=row[132+l:-32];assert len(proof)==328 and proof[:8]==b'SRARSP01'
    wire=offer[142:-32];ticket=proof[8:232];sig=proof[232:296]
    assert H(proof[:-32])==proof[-32:] and H(offer[:-32])==offer[-32:]
    t_rev=num(ticket,72,8);t_pin=ticket[80:112];ti,te=struct.unpack('<QQ',ticket[144:160]);we=num(wire,116,8)
    compat=t_rev==rev and t_pin==pin and ti<=observed_at<te and num(offer,50,8)<=observed_at<num(offer,58,8) and observed_at<we
    return dict(slot=slot,status='committed',historicalReceiptVerified=True,observedFreshnessCompatible=compat,currentAuthority=False,kind=wire[10],sequence=num(wire,108,8),wireExpiry=we,storedAt=num(clock,64,8)//10**9,storedRegistryRevision=t_rev,storedRegistryPin=t_pin.hex(),ticketIssued=ti,ticketExpiry=te,scopeSha256=hx(scope),workspaceIdSha256=hx(wire[12:28]),senderIdSha256=hx(wire[60:76]),recipientIdSha256=hx(wire[76:92]),taskIdSha256=hx(wire[28:44]),messageIdSha256=hx(wire[44:60]),correlationIdSha256=hx(wire[92:108]),metadataSha256=hx(wire[:152]),nonceSha256=hx(wire[124:148]),ciphertextSha256=hx(wire[152:-64]),ciphertextBytes=len(wire[152:-64]),wireSha256=hx(wire),wireBytes=len(wire),senderSignatureSha256=hx(wire[-64:]),receiverSignatureSha256=hx(sig),ticketSha256=hx(ticket),proofSha256=hx(proof),offerSha256=hx(offer),recordSha256=hx(row),storedClockSha256=hx(clock))
def verify_result(j,root,scope,epoch,rev,pin,wires,slot=None):
    assert set(j)=={'schema','syntheticOnly','metadataAndHashesOnly','historicalObservationOnly','currentAuthority','taskAuthority','scopeSha256','epoch','observedRegistryRevision','observedRegistryPin','observedAt','rosterSha256','ledgerSha256','provisionedSlots','committedSlots','records'}
    raw,rows=disk_rows(root);now=j['observedAt'];assert abs(int(time.time())-now)<=2
    expected=dict(schema='secret-private-receipt-inventory-v1',syntheticOnly=True,metadataAndHashesOnly=True,historicalObservationOnly=True,currentAuthority=False,taskAuthority=False,scopeSha256=hx(scope),epoch=epoch,observedRegistryRevision=rev,observedRegistryPin=pin.hex(),observedAt=now,rosterSha256=hx((root/'transport.roster').read_bytes()),ledgerSha256=hx(raw)if raw else None,provisionedSlots=len(wires),committedSlots=len(rows),records=[])
    for s in sorted(wires):
        if slot is not None and s!=slot:continue
        expected['records'].append(row_expected(s,rows[s],scope,rev,pin,now)if s in rows else dict(slot=s,status='notCommitted',configuredWireSha256=hx(wires[s]),historicalReceiptVerified=False,observedFreshnessCompatible=False,currentAuthority=False))
    assert j==expected
    return j
# Exact selected projection from the prior independent disk-byte row oracle,
# not from the new serializer or previous query response. Check legitimate
# observed time within a bounded interval (the new output contains no time of
# the current read or global ledger/roster metadata).
def selected_expected(root,scope,rev,pin,selection,detail,observed_at):
    _,rows=disk_rows(root)
    base=dict(schema='secret-local-operator-receipt-selection-v1',projection='detail' if detail else 'summary',
      syntheticOnly=True,metadataAndHashesOnly=True,historicalObservationOnly=True,currentAuthority=False,
      taskAuthority=False,delegatedAuthorization=False,remoteService=False,settlementEnabled=False)
    rec=[]
    for slot in selection:
        if slot not in rows:
            rec.append(dict(slot=slot,status='notCommitted',historicalReceiptVerified=False,observedFreshnessCompatible=False))
            continue
        r=row_expected(slot,rows[slot],scope,rev,pin,observed_at)
        fields=['slot','status','historicalReceiptVerified','observedFreshnessCompatible']
        if detail:fields+=['kind','wireBytes','wireExpiry','storedAt','storedRegistryRevision','wireSha256','proofSha256']
        rec.append({k:r[k] for k in fields})
    if detail:
        assert len(rec)==1
        base['record']=rec[0]
    else:
        n=sum(row['status']=='committed' for row in rec)
        base.update(selectedSlots=selection,committedSelectedSlots=n,historicallyVerifiedSelectedSlots=n,
          freshnessCompatibleSelectedSlots=sum(row['observedFreshnessCompatible'] for row in rec),records=rec)
    return (json.dumps(base,separators=(',',':'))+'\n').encode()
# Independent public-signature oracle using the pinned earlier synthetic
# registry history parser and receipt signature domain. No signing/key
# generation for this oracle and no native commitment/hash oracle call.
from v3_fixture import history as signed_history
from authority_oracle import verify_body,receipt_sig_input,Ed25519PublicKey,le
def original_retained_witness(row,slot,scope,epoch,root,anchor,history_wire):
    assert len(anchor)==136 and anchor[:8]==b'SECANC03' and H(anchor[:104])==anchor[104:]
    workspace,admin,genesis,local_recipient=anchor[8:24],anchor[24:56],anchor[56:88],anchor[88:104]
    hist=signed_history(history_wire,admin,workspace,genesis)
    assert row[:8]==b'SRAIBX01' and H(row[:-32])==row[-32:]
    clock=row[40:128];assert clock[:8]==b'SECRTM02'
    stored_at=num(clock,64,8)//10**9
    n=num(row,128,4);offer=row[132:132+n];proof=row[132+n:-32]
    assert offer[:8]==b'SRAREQ01' and H(offer[:-32])==offer[-32:]
    assert len(proof)==328 and proof[:8]==b'SRARSP01' and H(proof[:-32])==proof[-32:]
    assert offer[8:40]==scope and num(offer,40,8)==epoch and num(offer,48,2)==slot
    ticket,signature=proof[8:232],proof[232:296];wire=offer[142:-32]
    assert num(offer,138,4)==len(wire) and wire[:8]==b'SECRETV1'
    wire_hash=H(wire);sender,receiver=wire[60:76],wire[76:92]
    assert receiver==local_recipient and wire[12:28]==workspace
    # Independent exact route digest; roster pins also checked against
    # separately configured roster before reaching this function.
    route_body=b'SRARTE01'+anchor+scope+le(epoch)+struct.pack('<H',slot)+wire_hash
    assert row[8:40]==H(route_body+H(route_body))
    assert ticket[:8]==b'SECFRE03' and ticket[8:24]==workspace and ticket[24:40]==receiver and ticket[40:72]==genesis
    revision=num(ticket,72,8);pin=ticket[80:112];challenge=ticket[112:144]
    issued,expiry=num(ticket,144,8),num(ticket,152,8)
    assert 1<=revision<=len(hist) and hist[revision-1]['pin']==pin
    assert revision==num(offer,98,8) and pin==offer[106:138] and challenge==offer[66:98]
    assert num(offer,50,8)<=issued<=stored_at<expiry<=num(offer,58,8)
    wire_expiry=num(wire,116,8);assert stored_at<wire_expiry
    verify_body(admin,FRESH,ticket[:160],ticket[160:224])
    h=hist[revision-1]
    sender_pk,sg,s_sc,s_rev=h['members'][sender]
    receiver_pk,rg,r_sc,r_rev=h['members'][receiver]
    assert sender!=receiver and not s_rev and not r_rev and s_sc and r_sc
    assert h['pairs'][(sender,receiver)][:2]==(sg,rg)
    # Exact original commitment_fields order. The historical receiver's
    # signature (not a proof hash or metadata projection) authenticates c.
    commitment=H(b'SECRET-SRL2-RECEIVER-ACK-REVIEW-V1'+bytes([2])+scope+le(epoch)+struct.pack('<H',slot)+
        workspace+admin+genesis+sender+receiver+sender_pk+receiver_pk+le(sg)+le(rg)+
        wire[28:44]+wire[44:60]+wire[92:108]+wire[108:116]+wire[10:11]+wire[116:124]+
        wire_hash+le(revision)+pin+H(ticket)+challenge+le(expiry))
    Ed25519PublicKey.from_public_bytes(receiver_pk).verify(signature,receipt_sig_input(commitment))
    # Never emit any of these private witness components.
    return commitment,signature,proof,wire,ticket

def independent_retained_batch_expected(root,scope,epoch,anchor,history_wire,roster_pin,selection,material):
    assert 1<=len(selection)<=8 and selection==sorted(set(selection)) and len(material)==32*(1+len(selection))
    nonce=material[:32];salts=[material[32*(j+1):32*(j+2)] for j in range(len(selection))]
    assert all(map(any,[nonce,*salts])) and len(set([nonce,*salts]))==1+len(salts)
    domain=H(b'SECRET_PRIVATE_TRANSPORT_RECEIPT_BATCH_DOMAIN_V1'+scope+le(epoch)+roster_pin+nonce)
    # The actual file must still match the expectation independently
    # constructed earlier from the configured anchor and known fixture wires.
    roster_bytes=(root/'transport.roster').read_bytes()
    assert H(roster_bytes)==roster_pin and roster_bytes[:8]==b'SRAMRC02'
    assert roster_bytes[8:144]==anchor and roster_bytes[144:176]==scope and num(roster_bytes,176,8)==epoch
    nrows=roster_bytes[184];assert 1<=nrows<=8 and len(roster_bytes)==185+34*nrows+32
    assert H(roster_bytes[:-32])==roster_bytes[-32:]
    routes={num(roster_bytes,185+34*j,2):roster_bytes[187+34*j:219+34*j] for j in range(nrows)}
    assert len(routes)==nrows
    _,rows=disk_rows(root);witnesses=[]
    for slot in selection:
        w=original_retained_witness(rows[slot],slot,scope,epoch,root,anchor,history_wire)
        assert H(w[3])==routes[slot]
        witnesses.append(w)
    assert len({w[0] for w in witnesses})==len(selection)
    leaves=[H(b'SECRET_BATCH_LEAF_V1'+domain+w[0]+w[1]+salt) for w,salt in zip(witnesses,salts)]
    pair=lambda x,y:H(b'SECRET_BATCH_NODE_V1'+x+y)
    levels=[leaves]
    while len(levels[-1])>1:
        ls=levels[-1];levels.append([pair(ls[i],ls[i+1]) if i+1<len(ls) else ls[i] for i in range(0,len(ls),2)])
    n=len(leaves);root_hash=H(b'SECRET_BATCH_ROOT_V1'+domain+le(n)+levels[-1][0])
    # Independent path verification for every selected leaf. Paths stay private.
    proof_markers=[]
    for i,leaf in enumerate(leaves):
        pos=i;cur=leaf;siblings=[]
        for ls in levels[:-1]:
            if pos%2:siblings.append(ls[pos-1]);cur=pair(ls[pos-1],cur)
            elif pos+1<len(ls):siblings.append(ls[pos+1]);cur=pair(cur,ls[pos+1])
            pos//=2
        assert H(b'SECRET_BATCH_ROOT_V1'+domain+le(n)+cur)==root_hash
        proof_markers.extend(siblings)
    expected=dict(schema='secret-private-transport-batch-preview-v1',purpose='historical-transport-receipts',
       syntheticOnly=True,previewOnly=True,historicalObservationOnly=True,currentAuthority=False,taskAuthority=False,
       delegatedAuthorization=False,remoteService=False,settlementEnabled=False,anchorConfirmed=False,root=root_hash.hex(),
       count=n,historicalReceiptSignaturesVerified=n,membershipProofsVerified=n)
    # Selected private fields only used for local non-output tests; no root
    # or raw witness logged. One-leaf proof has no siblings; its private leaf
    # is still not allowed in stdout.
    markers=[material,nonce,*salts,domain,*leaves,*proof_markers]
    for w in witnesses:markers.extend(w)
    return (json.dumps(expected,separators=(',',':'))+'\n').encode(),markers
f=ScopedFixture(a.outer,mode='runtime',v3_path=a.fixture,v3_pin='86e24ca2dcb55485bb5f3480cee07b7d42992e91d7260d1a22abdb942fa02eae')
g=None
try:
    endpoint=f.roles['recipient'];recipient=f.member('recipient');anchor=(endpoint/'endpoint.anchor').read_bytes();scope=H(b'private synthetic inventory scope');epoch=77
    rev=f.a['history'][-1]['revision'];pin=f.a['history'][-1]['pin'];root=nr('secret-ivy004-receipt-multi-');bodies=[];roots=[root]
    def wire():
        body=payload(1,scopes=3,title='Synthetic query metadata',brief='Synthetic '+secrets.token_hex(12));bodies.append(body)
        z=subprocess.run([str(a.sealer),str(f.roles['sender']),recipient.hex(),secrets.token_bytes(16).hex(),secrets.token_bytes(16).hex(),'00'*16,'1',str(int(time.time())+180),body.hex()],capture_output=True,timeout=10,env=ENV);counts['sealer']+=1
        assert z.returncode==0 and not z.stderr;return bytes.fromhex(z.stdout.decode().strip())
    wires={7:wire(),22:wire(),1001:wire()}
    roster=b''.join(struct.pack('<H',s)+H(w)for s,w in sorted(wires.items()))
    call('multi','init',root,endpoint,scope,epoch,roster)
    def qry(mode='inventory',slot=None,r=rev,pin0=pin,ep=endpoint,scope0=scope,epoch0=epoch):
        args=(root,ep,scope0,epoch0,r,pin0)+((slot,)if slot is not None else())
        b=inv(root);before=inv(ep);j=call('query',mode,*args)
        assert inv(root)==b and inv(ep)==before
        return verify_result(j,root,scope,epoch,r,pin0,wires,slot)
    roster_pin=H((root/'transport.roster').read_bytes())
    canonical_roster_body=b'SRAMRC02'+anchor+scope+le(epoch)+bytes([len(wires)])+roster
    canonical_roster=canonical_roster_body+H(canonical_roster_body)
    assert canonical_roster==(root/'transport.roster').read_bytes()
    assert roster_pin==H(canonical_roster)
    def sq(mode,selection,r=rev,pin0=pin):
        detail=mode=='selected-detail';assert selection and (not detail or len(selection)==1)
        before=inv(root);before_ep=inv(endpoint);t0=int(time.time())
        j=call('query',mode,root,endpoint,scope,epoch,r,pin0,roster_pin,','.join(map(str,selection)))
        t1=int(time.time());assert t0<=t1<=t0+5
        assert inv(root)==before and inv(endpoint)==before_ep
        expected={selected_expected(root,scope,r,pin0,selection,detail,t) for t in range(t0,t1+1)}
        assert outputs[-1] in expected,'independent byte-exact selected metadata projection mismatch'
        return j
    def sd(label,mode,selection,scope0=scope,epoch0=epoch,r=rev,pin0=pin,rp=roster_pin,ep=endpoint,extra=()):
        deny('selected '+label,'query',mode,root,ep,scope0,epoch0,r,pin0,rp,selection,*extra,roots=(root,ep))
    # Fixed repeated bytes are explicitly synthetic test-only nonce/salts,
    # not real credentials, public fixture keys or anything derived from
    # selected metadata. Inputs are passed only through bounded private stdin.
    def mat(n,seed=17):
        return b''.join(bytes([seed+i])*32 for i in range(n+1))
    def bq(selection,material=None,r=rev,pin0=pin):
        material=mat(len(selection)) if material is None else material
        before=inv(root);before_ep=inv(endpoint)
        j=call('query','selected-transport-batch',root,endpoint,scope,epoch,r,pin0,roster_pin,','.join(map(str,selection)),data=material)
        assert inv(root)==before and inv(endpoint)==before_ep
        expected,markers=independent_retained_batch_expected(root,scope,epoch,anchor,f.a['history_wire'],roster_pin,selection,material)
        assert outputs[-1]==expected,'exact independent authentic retained-signature batch oracle mismatch'
        batch_private_markers.extend(markers)
        return j
    def bd(label,selection,material=None,scope0=scope,epoch0=epoch,r=rev,pin0=pin,rp=roster_pin,ep=endpoint,extra=()):
        material=mat(1) if material is None else material
        before=inv(root);before_ep=inv(ep)
        call('query','selected-transport-batch',root,ep,scope0,epoch0,r,pin0,rp,selection,*extra,data=material,ok=False)
        assert inv(root)==before and inv(ep)==before_ep
        check(True,'batch '+label)
    empty=qry();check(empty['committedSlots']==0 and not(root/'transport.inbox').exists(),'empty provisioned inventory verified without creating ledger')
    check(qry('slot',22)['records'][0]['status']=='notCommitted','exact configured uncommitted slot query returns no receipt')
    check(sq('selected-summary',[7,1001])['committedSelectedSlots']==0,'selected empty summary reports only two selected pending slots')
    check(sq('selected-detail',[1001])['record']['status']=='notCommitted','selected uncommitted detail exact no fabricated metadata')
    bd('empty configured receipt refuses entire preview','7')
    deny('unprovisioned slot refuses no output','query','slot',root,endpoint,scope,epoch,rev,pin,17,roots=(root,endpoint))
    def owner(slot,short=False):
        w=wires[slot];o=nr('secret-ivy003-authack-query-');roots.append(o)
        call('control','init',o,anchor,f.a['history_wire'],rev,pin,scope,epoch,slot,w)
        i=json.loads(call('control','issue',o));ch=bytes.fromhex(i['challenge'])
        if short:
            n=int(time.time());t=sign_body(Ed25519PrivateKey.from_private_bytes(f.a['seed']),FRESH,freshness_body(workspace=f.a['workspace'],member=recipient,genesis=f.a['genesis'],revision=rev,pin=pin,challenge=ch,issued=n,expiry=n+4))
        else:t=f.freshness('recipient',ch)
        offer=call('owner','offer',o);p=call('multi','commit',root,endpoint,t,data=offer)
        ans=json.loads(call('owner','accept',o,data=p));assert ans['duplicate']is False
        return o,t,offer
    o1,t1,offer1=owner(22,short=True);o2,t2,offer2=owner(7)
    before=inv(root);endpoint_before=f.snapshot();j=qry()
    check(j['committedSlots']==2 and [x['slot']for x in j['records']]==[7,22,1001] and all(x['observedFreshnessCompatible']for x in j['records'][:2]),'two independent receipts plus missing slot exact metadata and hashes')
    check(qry('slot',7)['records'][0]==j['records'][0],'individual slot output matches exact inventory projection')
    check(qry('slot',22)['records'][0]==j['records'][1],'second individual scoped proof hash matches disk oracle')
    check(qry('slot',1001)['records'][0]['status']=='notCommitted','configured pending slot cannot fabricate receipt')
    check(inv(root)==before and f.snapshot()==endpoint_before,'all successful metadata queries byte-identical disk and native endpoint state')
    selected_before=(inv(root),f.snapshot())
    one=sq('selected-summary',[7]);check(one['committedSelectedSlots']==1 and one['selectedSlots']==[7],'selected summary single committed row excludes other committed and configured rows')
    mixed=sq('selected-summary',[7,1001]);check(mixed['committedSelectedSlots']==1 and len(mixed['records'])==2,'selected mixed committed/uncommitted subset exact')
    all3=sq('selected-summary',[7,22,1001]);check(all3['committedSelectedSlots']==2 and all3['selectedSlots']==[7,22,1001],'all three explicitly selected rows without global fields')
    one_detail=sq('selected-detail',[7]);check(one_detail['record']['slot']==7 and one_detail['record']['historicalReceiptVerified'],'selected committed detail exact independent disk and proof-only hashes')
    check(sq('selected-detail',[1001])['record']['status']=='notCommitted','selected pending detail omits every unproved field')
    check((inv(root),f.snapshot())==selected_before,'selected successful processes preserve all synthetic roots and roles')
    sd('wrong complete roster hash refuses','selected-detail','7',rp=H(b'unrelated roster'))
    sd('trailing roster checksum not complete roster hash refuses','selected-summary','7',rp=(root/'transport.roster').read_bytes()[-32:])
    sd('zero roster hash refuses','selected-summary','7',rp=bytes(32))
    for label,value in [('unconfigured only','17'),('mixed unconfigured','7,17'),('duplicate','7,7'),('descending','22,7'),('trailing comma','7,'),('empty field','7,,22'),('empty',''),('wildcard','*'),('leading zero','07'),('zero','0'),('too high','1025'),('too many','1,2,3,4,5,6,7,8,9'),('space','7, 22')]:
        sd(label+' selection refusal','selected-summary',value)
    sd('detail multiple slots refuses','selected-detail','7,22')
    sd('wrong scope refuses','selected-detail','7',scope0=H(b'not this scope'))
    sd('wrong epoch refuses','selected-summary','7',epoch0=epoch+1)
    sd('wrong revision refuses','selected-detail','7',r=rev+1)
    sd('older revision refuses','selected-detail','7',r=0)
    sd('wrong signed pin refuses','selected-summary','7',pin0=H(b'wrong signed pin'))
    sd('wrong enrolled member root refuses','selected-detail','7',ep=f.roles['sender'])
    sd('same root as endpoint refuses','selected-detail','7',ep=root)
    sd('extra argument refuses','selected-detail','7',extra=('extra',))
    deny('selected missing last argument refuses','query','selected-summary',root,endpoint,scope,epoch,rev,pin,roster_pin,roots=(root,endpoint))
    deny('selected unknown mode refuses','query','selected-invalid',root,endpoint,scope,epoch,rev,pin,roster_pin,7,roots=(root,endpoint))
    batch_before=(inv(root),f.snapshot())
    b1=bq([7]);check(b1['count']==1 and b1['historicalReceiptSignaturesVerified']==1 and b1['membershipProofsVerified']==1,'batch one selected exact actual historical receiver signature and root')
    b2=bq([7,22]);check(b2['count']==2 and b2['membershipProofsVerified']==2 and b2['anchorConfirmed']is False,'batch two actual selected private receipts exact independent commitment and proofs')
    b3=bq([7,22],mat(2,41));check(b3['root']!=b2['root'],'batch alternate explicit private nonce/salts changes root, still exact')
    check((inv(root),f.snapshot())==batch_before,'batch all actual successful preview reads preserve bytes and roles')
    bd('mixed configured uncommitted required slot refuses whole preview','7,1001',mat(2))
    bd('unconfigured slot refuses','17')
    bd('duplicate slot refuses','7,7',mat(2))
    bd('descending selection refuses','22,7',mat(2))
    bd('missing selection refuses','')
    bd('wrong roster commitment refuses','7',rp=H(b'wrong configured roster'))
    bd('wrong scope refuses','7',scope0=H(b'wrong configured scope'))
    bd('wrong epoch refuses','7',epoch0=epoch+1)
    bd('wrong expected revision refuses','7',r=rev+1)
    bd('wrong expected signed pin refuses','7',pin0=H(b'wrong signed pin'))
    bd('wrong local recipient refuses','7',ep=f.roles['sender'])
    bd('short private material refuses','7',bytes(63))
    bd('trailing private material refuses','7',mat(1)+b'x')
    bd('zero nonce refuses','7',bytes(32)+bytes([19])*32)
    bd('zero salt refuses','7',bytes([17])*32+bytes(32))
    bd('salt equals nonce refuses','7',bytes([17])*64)
    bd('duplicate salt refuses','7,22',bytes([17])*32+bytes([18])*64)
    bd('selected metadata JSON is not receipt material','7',b'{"proofSha256":"not-a-receipt"}')
    bd('extra arguments cannot become authority','7',extra=('extra',))
    tests=[
      ('wrong scope',('inventory',root,endpoint,H(b'wrong'),epoch,rev,pin)),
      ('wrong epoch',('inventory',root,endpoint,scope,epoch+1,rev,pin)),
      ('stale or future expected floor',('inventory',root,endpoint,scope,epoch,rev+1,pin)),
      ('wrong expected signed pin',('inventory',root,endpoint,scope,epoch,rev,H(b'wrong pin'))),
      ('wrong local member root',('inventory',root,f.roles['sender'],scope,epoch,rev,pin)),
      ('unexpected extra argument',('inventory',root,endpoint,scope,epoch,rev,pin,'extra')),
      ('slot zero',('slot',root,endpoint,scope,epoch,rev,pin,0)),
    ]
    for label,args in tests:deny(label+' refused unchanged','query',*args,roots=(root,endpoint))
    g=ScopedFixture(a.outer,mode='runtime',v3_path=a.fixture,v3_pin='86e24ca2dcb55485bb5f3480cee07b7d42992e91d7260d1a22abdb942fa02eae')
    deny('different provisioned workspace/identity refused','query','inventory',root,g.roles['recipient'],scope,epoch,rev,pin,roots=(root,g.roles['recipient']))
    sd('different independently provisioned workspace refuses','selected-detail','7',ep=g.roles['recipient'])
    # No pending candidate is deleted/adopted. Exclusive route lock specifically
    # invokes native bridge strict pending policy for both independent roots.
    for lockroot in (root,endpoint):
        pending=lockroot/'.secret.pending';assert not pending.exists();pending.write_bytes(b'synthetic unknown pending')
        deny('unknown pending '+('route'if lockroot==root else'endpoint')+' refuses query unchanged','query','inventory',root,endpoint,scope,epoch,rev,pin,roots=(root,endpoint))
        sd('unknown pending '+('route'if lockroot==root else'endpoint')+' refuses unchanged','selected-detail','7')
        bd('unknown pending '+('route'if lockroot==root else'endpoint')+' refuses without cleanup','7')
        pending.unlink()
    for lockroot in (root,endpoint):
        with (lockroot/'.secret.lock').open('rb')as l:
            fcntl.flock(l,fcntl.LOCK_EX|fcntl.LOCK_NB)
            deny('real existing '+('route'if lockroot==root else'endpoint')+' lock contention refuses query unchanged','query','inventory',root,endpoint,scope,epoch,rev,pin,roots=(root,endpoint))
            sd('real lock contention '+('route'if lockroot==root else'endpoint')+' refuses unchanged','selected-summary','7')
            bd('real lock contention '+('route'if lockroot==root else'endpoint')+' refuses unchanged','7')
            fcntl.flock(l,fcntl.LOCK_UN)
    # Corrupt a different record while querying good slot: no bypass.
    raw,rows=disk_rows(root);row=rows[22];off=129+6+len(rows[7])+6;l=num(row,128,4)
    p22=bytearray(row[132+l:-32]);p22[232]^=1;p22=bytes(p22[:-32])+H(bytes(p22[:-32]))
    changed=row[:132+l]+p22;changed+=H(changed)
    altered=raw[:off]+changed;altered+=H(altered);assert len(altered)==len(raw)
    path=root/'transport.inbox';path.write_bytes(altered)
    deny('bad nonselected retained signature with regenerated checksums blocks slot query','query','slot',root,endpoint,scope,epoch,rev,pin,7,roots=(root,endpoint))
    deny('bad retained signature with regenerated checksums blocks entire inventory','query','inventory',root,endpoint,scope,epoch,rev,pin,roots=(root,endpoint))
    sd('bad nonselected historical signature blocks selected detail','selected-detail','7')
    sd('bad nonselected historical signature blocks selected summary','selected-summary','7,1001')
    bd('corrupt hidden historical signature refuses whole batch','7')
    path.write_bytes(raw)
    # Restore only the earlier test-created synthetic images after controlled
    # corruption. Native query never writes them.
    rp0=root/'transport.roster';roster_original=rp0.read_bytes()
    broken=bytearray(roster_original);broken[-1]^=1;rp0.write_bytes(broken)
    sd('bad roster checksum refuses','selected-detail','7')
    rp0.write_bytes(roster_original)
    broken=bytearray(raw);broken[-1]^=1;path.write_bytes(broken)
    sd('bad ledger checksum refuses','selected-summary','7')
    path.write_bytes(raw)
    time.sleep(max(0,num(t1,152,8)+1-time.time()))
    j=qry();check(j['records'][1]['historicalReceiptVerified'] and not j['records'][1]['observedFreshnessCompatible']and j['records'][0]['observedFreshnessCompatible'],'expired retained receipt remains authenticated historical metadata, never compatible with current freshness')
    ex=sq('selected-detail',[22]);check(ex['record']['historicalReceiptVerified'] and not ex['record']['observedFreshnessCompatible'],'selected expired retained proof remains historical, incompatible now')
    expired=bq([22]);check(expired['historicalReceiptSignaturesVerified']==1 and expired['currentAuthority']is False,'batch expired historical proof remains exact signed evidence, never current')
    assert f.revoke('sender')==2
    f.endpoint('recipient','challenge-receive','1');f.admin_issue('recipient');f.endpoint('recipient','expect');f.refresh()
    deny('new locally observed signed floor but uninstalled history refuses inventory','query','inventory',root,endpoint,scope,epoch,rev,pin,roots=(root,endpoint))
    sd('new observed but not installed signed floor refuses','selected-detail','7')
    bd('new observed but not installed signed floor refuses preview','7')
    f.install('recipient');rev2=f.a['history'][-1]['revision'];pin2=f.a['history'][-1]['pin'];assert rev2==2
    deny('old expected signed floor after independent install refuses inventory','query','inventory',root,endpoint,scope,epoch,rev,pin,roots=(root,endpoint))
    sd('old expected signed floor after install refuses','selected-summary','7')
    bd('old expected signed floor after install refuses preview','7')
    j=qry(r=rev2,pin0=pin2);check(all(x['historicalReceiptVerified']and not x['observedFreshnessCompatible']for x in j['records'][:2])and j['currentAuthority']is False,'active recipient can inspect historically signed receipts after sender revocation; no current authority')
    sr=sq('selected-summary',[7,22],r=rev2,pin0=pin2)
    check(sr['historicallyVerifiedSelectedSlots']==2 and sr['freshnessCompatibleSelectedSlots']==0 and sr['currentAuthority']is False,'selected active recipient after sender revoke: both historical and no freshness authority')
    revoked=bq([7,22],r=rev2,pin0=pin2);check(revoked['root']==b2['root'] and revoked['anchorConfirmed']is False,'batch active recipient with newly installed sender revoke: exact same historical root, no current authority')
    assert f.revoke('recipient')==3
    f.endpoint('recipient','challenge-receive','1');f.admin_issue('recipient');f.endpoint('recipient','expect');f.refresh()
    deny('recipient newer observed revocation floor refuses old query scope','query','inventory',root,endpoint,scope,epoch,rev2,pin2,roots=(root,endpoint))
    sd('recipient newer observed revoke floor refuses old selection','selected-detail','7',r=rev2,pin0=pin2)
    bd('newer observed recipient revoke floor refuses stale preview','7',r=rev2,pin0=pin2)
    f.install('recipient');rev3=f.a['history'][-1]['revision'];pin3=f.a['history'][-1]['pin'];assert rev3==3
    deny('actually revoked local recipient with newest exact signed floor cannot query inventory','query','inventory',root,endpoint,scope,epoch,rev3,pin3,roots=(root,endpoint))
    deny('actually revoked local recipient cannot query individual receipt','query','slot',root,endpoint,scope,epoch,rev3,pin3,7,roots=(root,endpoint))
    sd('revoked recipient newest exact floor cannot selected summary','selected-summary','7',r=rev3,pin0=pin3)
    sd('revoked recipient newest exact floor cannot selected detail','selected-detail','7',r=rev3,pin0=pin3)
    check(all(not any(k in out for k in (b'ledgerSha256',b'rosterSha256',b'provisionedSlots',b'committedSlots',b'configuredWireSha256',b'workspaceIdSha256',b'taskIdSha256',b'ciphertextSha256',b'senderSignatureSha256',b'ticketSha256')) for out in selected_outputs),'selected actual responses contain no global metadata or hashed identifiers')
    bd('newest exact revoked recipient floor refuses preview','7',r=rev3,pin0=pin3)
    assert all(v not in out and v.hex().encode() not in out for out in batch_outputs for v in batch_private_markers if len(v)>=16)
    assert all(not any(k in out for k in (b'proofSha256',b'wireSha256',b'ledgerSha256',b'rosterSha256',b'signature',b'salt',b'nonce',b'slot',b'siblings',b'workspaceId',b'taskId')) for out in batch_outputs)
    check(True,'actual batch outputs contain only typed aggregate root/count and false authority; no private material')
    # scan every actual successful response, not merely claimed schema.
    hidden=[*bodies,*f.private_markers(),*g.private_markers()]
    for w in wires.values():hidden.extend([w,w[12:28],w[28:44],w[44:60],w[60:76],w[76:92],w[124:148],w[152:-64],w[-64:]])
    for b in rows.values():
        l=num(b,128,4);p0=b[132+l:-32];hidden.extend([b,p0,p0[8:232],p0[232:296]])
    assert all(v not in out and v.hex().encode()not in out for out in outputs for v in hidden if len(v)>=16)
    check(True,'all native inventory/slot responses contain no raw IDs, ciphertext, proof, signatures, plaintext or private markers')
finally:
    if g:g.close()
    f.close()
# Separate extra fixture: exact same previously permitted PR6 synthetic role
# setup/native owner, independent fresh roster of eight slots. This extends
# rather than replaces the original 118-group PR13/PR15 QA above.
capacity_counts_before=dict(counts)
capacity_batch_before=dict(batch_counts)
capacity_selected_before=dict(selected_counts)
capacity_labels_before=len(labels)
capacity_outputs_before=len(outputs)
capacity_private=[]
capacity_batch_outputs=[]
capacity_success_sizes=[]
hc=ScopedFixture(a.outer,mode='runtime',v3_path=a.fixture,v3_pin='86e24ca2dcb55485bb5f3480cee07b7d42992e91d7260d1a22abdb942fa02eae')
try:
    ce=hc.roles['recipient']; cr=hc.member('recipient')
    ca=(ce/'endpoint.anchor').read_bytes()
    cs=H(b'private synthetic capacity receipt roster');cy=91
    cv=hc.a['history'][-1]['revision'];cpin=hc.a['history'][-1]['pin']
    croot=nr('secret-ivy004-receipt-multi-capacity-')
    cslots=[1,7,22,63,128,511,1001,1024]
    cbodies=[]
    cowner_roots=[]
    def capacity_wire():
        material=payload(1,scopes=3,title='Synthetic capacity receipt',brief='Synthetic '+secrets.token_hex(12))
        cbodies.append(material)
        z=subprocess.run([str(a.sealer),str(hc.roles['sender']),cr.hex(),secrets.token_bytes(16).hex(),secrets.token_bytes(16).hex(),'00'*16,'1',str(int(time.time())+180),material.hex()],capture_output=True,timeout=10,env=ENV);counts['sealer']+=1
        assert z.returncode==0 and not z.stderr
        return bytes.fromhex(z.stdout.decode().strip())
    cwires={slot:capacity_wire() for slot in cslots}
    assert len(set(map(H,cwires.values())))==8
    croster=b''.join(struct.pack('<H',s)+H(cwires[s])for s in cslots)
    call('multi','init',croot,ce,cs,cy,croster)
    canonical_croster_body=b'SRAMRC02'+ca+cs+le(cy)+bytes([8])+croster
    canonical_croster=canonical_croster_body+H(canonical_croster_body)
    c_roster_pin=H(canonical_croster)
    check((croot/'transport.roster').read_bytes()==canonical_croster and not (croot/'transport.inbox').exists(),
      'capacity exact independently configured full eight-slot roster, no manufactured ledger')
    def capacity_material(n,seed=61):
        assert 1<=n<=9 and 1<=seed<=246
        return b''.join(bytes([seed+i])*32 for i in range(n+1))
    def capacity_snapshot():
        # Per-call observation must preserve actual native inbox, configured
        # recipient, other provisioned roles and every detached owner root.
        return inv(croot),hc.snapshot(),tuple(inv(p)for p in cowner_roots)
    def cap_deny(label,selection,material=None,rp=c_roster_pin):
        material=capacity_material(1) if material is None else material
        before=capacity_snapshot()
        call('query','selected-transport-batch',croot,ce,cs,cy,cv,cpin,rp,selection,data=material,ok=False)
        assert capacity_snapshot()==before
        check(True,'capacity '+label)
    def cap_positive(label,selection,material=None,expected_root=None,different_from=None):
        material=capacity_material(len(selection)) if material is None else material
        before=capacity_snapshot()
        j=call('query','selected-transport-batch',croot,ce,cs,cy,cv,cpin,c_roster_pin,','.join(map(str,selection)),data=material)
        assert capacity_snapshot()==before
        expected,markers=independent_retained_batch_expected(croot,cs,cy,ca,hc.a['history_wire'],c_roster_pin,selection,material)
        assert outputs[-1]==expected and j['count']==len(selection)
        assert j['historicalReceiptSignaturesVerified']==len(selection) and j['membershipProofsVerified']==len(selection)
        assert not j['currentAuthority'] and not j['anchorConfirmed'] and not j['taskAuthority'] and not j['remoteService']
        if expected_root is not None:assert j['root']==expected_root
        if different_from is not None:assert j['root']!=different_from
        capacity_private.extend(markers);capacity_batch_outputs.append(outputs[-1])
        capacity_success_sizes.append(len(selection))
        check(True,'capacity '+label)
        return j['root']
    cap_deny('empty eight-slot configured roster does not fabricate receipt','1')
    committed=[]
    for slot in cslots:
        # Exact old local detached owner, genuine owner challenge/ticket and
        # native recipient signature; no user credential or fabricated proof.
        co=nr('secret-ivy003-authack-capacity-');cowner_roots.append(co)
        w=cwires[slot]
        call('control','init',co,ca,hc.a['history_wire'],cv,cpin,cs,cy,slot,w)
        info=json.loads(call('control','issue',co));ch=bytes.fromhex(info['challenge'])
        ticket=hc.freshness('recipient',ch)
        offer=call('owner','offer',co)
        response=call('multi','commit',croot,ce,ticket,data=offer)
        answer=json.loads(call('owner','accept',co,data=response))
        assert answer['duplicate']is False
        committed.append(slot)
        _,rowmap=disk_rows(croot)
        assert sorted(rowmap)==committed
        actual_witness=original_retained_witness(rowmap[slot],slot,cs,cy,croot,ca,hc.a['history_wire'])
        assert actual_witness[3]==w and H(w)==H(cwires[slot])
        capacity_private.extend(actual_witness)
        check(True,'capacity genuine committed receipt number '+str(len(committed))+' original signature verifies')
        if len(committed)==3:
            root3=cap_positive('actual three committed witnesses with odd tree promotion and all memberships',committed)
            cap_deny('mixed first three and uncommitted fourth refuses whole batch',','.join(map(str,cslots[:4])),capacity_material(4))
    assert committed==cslots
    root8=cap_positive('actual maximum eight committed witnesses exact independent root and eight memberships',cslots)
    cap_positive('same selected first three historical root after five additional unrelated commits',cslots[:3],expected_root=root3)
    cap_positive('noncontiguous odd five selected committed signatures and memberships',[cslots[i]for i in (0,2,3,6,7)])
    cap_positive('odd seven selected signatures and independently promoted path',cslots[1:])
    cap_positive('maximum eight alternate private test nonce and salts independently change root',cslots,capacity_material(8,101),different_from=root8)
    before=capacity_snapshot()
    legacy=call('query','inventory',croot,ce,cs,cy,cv,cpin)
    assert verify_result(legacy,croot,cs,cy,cv,cpin,cwires)['committedSlots']==8 and capacity_snapshot()==before
    check(True,'capacity legacy full roster query still exact and read-only for eight committed native rows')
    before=capacity_snapshot();t0=int(time.time())
    summary=call('query','selected-summary',croot,ce,cs,cy,cv,cpin,c_roster_pin,','.join(map(str,cslots)))
    t1=int(time.time())
    assert t0<=t1<=t0+5 and capacity_snapshot()==before
    assert summary['historicallyVerifiedSelectedSlots']==8 and outputs[-1]in {selected_expected(croot,cs,cv,cpin,cslots,False,t)for t in range(t0,t1+1)}
    check(True,'capacity selected metadata compatibility exact snapshot for all eight explicit slots')
    cap_deny('nine valid distinct slot numbers exceeds full capacity',','.join(map(str,[*cslots[:-1],1023,cslots[-1]])),capacity_material(9))
    cap_deny('maximum size duplicate selection refused',','.join(map(str,[*cslots[:-1],cslots[-2]])),capacity_material(8))
    cap_deny('maximum size descending selection refused',','.join(map(str,reversed(cslots))),capacity_material(8))
    cap_deny('maximum size wrong independently configured roster pin refused',','.join(map(str,cslots)),capacity_material(8),rp=H(b'unrelated capacity roster'))
    cap_deny('maximum size short private frame refused',','.join(map(str,cslots)),capacity_material(8)[:-1])
    cap_deny('maximum size trailing private frame refused',','.join(map(str,cslots)),capacity_material(8)+b'x')
    valid=capacity_material(8)
    cap_deny('maximum size duplicate last salt refused',','.join(map(str,cslots)),valid[:-32]+valid[-64:-32])
    cap_deny('maximum size last salt aliases private nonce refused',','.join(map(str,cslots)),valid[:-32]+valid[:32])
    # Damage only the test-generated eighth row, keep exact original raw bytes
    # for restoration. Recalculate unkeyed proof, row and ledger checksums;
    # a three-slot preview must still reject the hidden eighth signature.
    raw8,rows8=disk_rows(croot)
    assert sorted(rows8)==cslots and raw8 is not None
    off=129
    for slot in cslots:
        row_slot,row_n=struct.unpack('<HI',raw8[off:off+6]);off+=6
        assert row_slot==slot and raw8[off:off+row_n]==rows8[slot]
        if slot==cslots[-1]:break
        off+=row_n
    row=rows8[cslots[-1]];n=num(row,128,4)
    original_proof=row[132+n:-32];assert len(original_proof)==328
    bad_proof=bytearray(original_proof);bad_proof[232]^=1
    bad_proof=bytes(bad_proof[:-32])+H(bytes(bad_proof[:-32]))
    changed=row[:132+n]+bad_proof;changed+=H(changed)
    altered=raw8[:off]+changed;altered+=H(altered)
    assert off+len(changed)==len(raw8)-32 and len(altered)==len(raw8)
    ledger=croot/'transport.inbox';assert ledger.read_bytes()==raw8
    ledger.write_bytes(altered)
    try:
        cap_deny('hidden eighth recipient signature damage blocks unrelated first three selection',','.join(map(str,cslots[:3])),capacity_material(3))
    finally:
        # Only restore exact bytes of this new isolated synthetic test file.
        ledger.write_bytes(raw8)
    assert ledger.read_bytes()==raw8
    cap_positive('all eight recover exact pre-damage commitment after test-only restoration',cslots,expected_root=root8)
    assert sorted(disk_rows(croot)[1])==cslots
    for row in rows8.values():
        n=num(row,128,4);p0=row[132+n:-32]
        capacity_private.extend([row,p0,p0[8:232],p0[232:296]])
    for w in cwires.values():
        capacity_private.extend([w,w[12:28],w[28:44],w[44:60],w[60:76],w[76:92],w[124:148],w[152:-64],w[-64:]])
    generic_private=[*cbodies,*hc.private_markers(),*capacity_private]
    # The aggregate-only batch outputs must exclude every exact private
    # witness/commitment, salt, nonce, domain, proof leaf/sibling and marker;
    # legacy metadata intentionally retains its prior public hashes, so scan
    # raw fixture data separately there without rewriting its schema.
    assert all(v not in out and v.hex().encode()not in out for out in capacity_batch_outputs for v in generic_private if len(v)>=16)
    assert all(not any(k in out for k in (b'proofSha256',b'wireSha256',b'ledgerSha256',b'rosterSha256',b'signature',b'salt',b'nonce',b'slot',b'siblings',b'workspaceId',b'taskId'))for out in capacity_batch_outputs)
    check(True,'capacity exact aggregate-only successful outputs contain no private signature/proof/salt/nonce/domain or slot marker')
finally:
    hc.close()
capacity_stats=dict(assertionGroups=len(labels)-capacity_labels_before,
    processCounts={k:counts[k]-capacity_counts_before[k]for k in counts},
    batchNativeQueryCounts={k:batch_counts[k]-capacity_batch_before[k]for k in batch_counts},
    selectedNativeQueryCounts={k:selected_counts[k]-capacity_selected_before[k]for k in selected_counts},
    successfulNativeQueries=len(outputs)-capacity_outputs_before,
    committedReceiptCount=8,successfulBatchSelectionSizes=capacity_success_sizes,
    historicalSignatureAndMembershipOracle=True,aggregateOnlyPrivateOutputVerified=True,
    newFixtureLocalSyntheticOnly=True,currentAuthority=False,anchorConfirmed=False)

print(json.dumps({'filesystem':fs,'nativeQuerySha256':a.query_sha,'capacityProbe':capacity_stats,'assertionGroups':len(labels),'checks':labels,'processCounts':counts, 'successfulNativeQueries':len(outputs),'selectedNativeQueryCounts':selected_counts, 'batchNativeQueryCounts':batch_counts,'batchSuccessfulQueries':len(batch_outputs),'exactIndependentHistoricalReceiptSignatureAndMembershipOracle':True,'legacyQueryCalls':counts['query']-sum(selected_counts.values())-sum(batch_counts.values()),'legacySuccessfulQueries':len(outputs)-len(selected_outputs)-len(batch_outputs),'selectedSuccessfulQueries':len(selected_outputs),'selectedByteExactOracle':True,'exactPublicMetadataHashOracle':True,'historicalCurrentDistinction':True,'readOnlyNoMutation':True,'actualLocalRecipientRevocationRefused':True,'taskEffectAuthority':False,'externalNetwork':False,'walletUsed':False,'realProviders':False},sort_keys=True))
