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
    r=subprocess.run(cmd(kind,mode,*args),input=data,capture_output=True,timeout=12,env=ENV)
    assert r.returncode==(0 if ok else 2)and not r.stderr,kind+' '+mode+' unexpected native result'
    if not ok:assert not r.stdout
    if kind=='query' and ok:
        assert len(r.stdout)<32768 and r.stdout.endswith(b'\n');outputs.append(r.stdout);return json.loads(r.stdout)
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
    empty=qry();check(empty['committedSlots']==0 and not(root/'transport.inbox').exists(),'empty provisioned inventory verified without creating ledger')
    check(qry('slot',22)['records'][0]['status']=='notCommitted','exact configured uncommitted slot query returns no receipt')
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
    # No pending candidate is deleted/adopted. Exclusive route lock specifically
    # invokes native bridge strict pending policy for both independent roots.
    for lockroot in (root,endpoint):
        pending=lockroot/'.secret.pending';assert not pending.exists();pending.write_bytes(b'synthetic unknown pending')
        deny('unknown pending '+('route'if lockroot==root else'endpoint')+' refuses query unchanged','query','inventory',root,endpoint,scope,epoch,rev,pin,roots=(root,endpoint))
        pending.unlink()
    for lockroot in (root,endpoint):
        with (lockroot/'.secret.lock').open('rb')as l:
            fcntl.flock(l,fcntl.LOCK_EX|fcntl.LOCK_NB)
            deny('real existing '+('route'if lockroot==root else'endpoint')+' lock contention refuses query unchanged','query','inventory',root,endpoint,scope,epoch,rev,pin,roots=(root,endpoint))
            fcntl.flock(l,fcntl.LOCK_UN)
    # Corrupt a different record while querying good slot: no bypass.
    raw,rows=disk_rows(root);row=rows[22];off=129+6+len(rows[7])+6;l=num(row,128,4)
    p22=bytearray(row[132+l:-32]);p22[232]^=1;p22=bytes(p22[:-32])+H(bytes(p22[:-32]))
    changed=row[:132+l]+p22;changed+=H(changed)
    altered=raw[:off]+changed;altered+=H(altered);assert len(altered)==len(raw)
    path=root/'transport.inbox';path.write_bytes(altered)
    deny('bad nonselected retained signature with regenerated checksums blocks slot query','query','slot',root,endpoint,scope,epoch,rev,pin,7,roots=(root,endpoint))
    deny('bad retained signature with regenerated checksums blocks entire inventory','query','inventory',root,endpoint,scope,epoch,rev,pin,roots=(root,endpoint))
    path.write_bytes(raw)
    time.sleep(max(0,num(t1,152,8)+1-time.time()))
    j=qry();check(j['records'][1]['historicalReceiptVerified'] and not j['records'][1]['observedFreshnessCompatible']and j['records'][0]['observedFreshnessCompatible'],'expired retained receipt remains authenticated historical metadata, never compatible with current freshness')
    assert f.revoke('sender')==2
    f.endpoint('recipient','challenge-receive','1');f.admin_issue('recipient');f.endpoint('recipient','expect');f.refresh()
    deny('new locally observed signed floor but uninstalled history refuses inventory','query','inventory',root,endpoint,scope,epoch,rev,pin,roots=(root,endpoint))
    f.install('recipient');rev2=f.a['history'][-1]['revision'];pin2=f.a['history'][-1]['pin'];assert rev2==2
    deny('old expected signed floor after independent install refuses inventory','query','inventory',root,endpoint,scope,epoch,rev,pin,roots=(root,endpoint))
    j=qry(r=rev2,pin0=pin2);check(all(x['historicalReceiptVerified']and not x['observedFreshnessCompatible']for x in j['records'][:2])and j['currentAuthority']is False,'active recipient can inspect historically signed receipts after sender revocation; no current authority')
    assert f.revoke('recipient')==3
    f.endpoint('recipient','challenge-receive','1');f.admin_issue('recipient');f.endpoint('recipient','expect');f.refresh()
    deny('recipient newer observed revocation floor refuses old query scope','query','inventory',root,endpoint,scope,epoch,rev2,pin2,roots=(root,endpoint))
    f.install('recipient');rev3=f.a['history'][-1]['revision'];pin3=f.a['history'][-1]['pin'];assert rev3==3
    deny('actually revoked local recipient with newest exact signed floor cannot query inventory','query','inventory',root,endpoint,scope,epoch,rev3,pin3,roots=(root,endpoint))
    deny('actually revoked local recipient cannot query individual receipt','query','slot',root,endpoint,scope,epoch,rev3,pin3,7,roots=(root,endpoint))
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
print(json.dumps({'filesystem':fs,'nativeQuerySha256':a.query_sha,'assertionGroups':len(labels),'checks':labels,'processCounts':counts,'successfulNativeQueries':len(outputs),'exactPublicMetadataHashOracle':True,'historicalCurrentDistinction':True,'readOnlyNoMutation':True,'actualLocalRecipientRevocationRefused':True,'taskEffectAuthority':False,'externalNetwork':False,'walletUsed':False,'realProviders':False},sort_keys=True))
