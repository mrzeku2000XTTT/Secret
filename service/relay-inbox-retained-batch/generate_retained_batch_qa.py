#!/usr/bin/env python3
"""Source-only overlay of exact previously permitted synthetic PR6/PR13 QA.
This generator only emits test source. Never builds or executes a fixture.
The generated harness must be independently reviewed/run in private isolated
namespace, using only prior synthetic fixture; no V5 or real credentials.
"""
import argparse,ast,hashlib
from pathlib import Path
ap=argparse.ArgumentParser();ap.add_argument('--prior',required=True,type=Path);ap.add_argument('--output',required=True,type=Path);a=ap.parse_args()
raw=a.prior.read_bytes()
assert hashlib.sha256(raw).hexdigest()=='c87fa897064b3ecb3fc9531c29ba577d513d84964eb52b244c295c9c7d0735f5'
s=raw.decode()
def rep(x,y):
 global s
 assert s.count(x)==1,x[:120];s=s.replace(x,y)
def before(x,y):rep(x,y+x)
def after(x,y):rep(x,x+y)

after("selected_outputs=[]\n",'''batch_counts=dict(success=0,refused=0)
batch_outputs=[];batch_private_markers=[]
''')
rep("    selected=kind=='query' and mode.startswith('selected-')\n    if selected:selected_counts['success' if ok else 'refused']+=1",
'''    batch=kind=='query' and mode=='selected-transport-batch'
    selected=kind=='query' and mode.startswith('selected-') and not batch
    if batch:batch_counts['success' if ok else 'refused']+=1
    if selected:selected_counts['success' if ok else 'refused']+=1''')
after("        if selected:selected_outputs.append(r.stdout)\n","        if batch:batch_outputs.append(r.stdout)\n")
before("f=ScopedFixture(a.outer,mode='runtime',v3_path=a.fixture",
'''# Independent public-signature oracle using the pinned earlier synthetic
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
    return (json.dumps(expected,separators=(',',':'))+'\\n').encode(),markers
''')
# Parent selected harness derived roster pin from stored freshly initialized
# fixture; here also independently reconstruct from known configured anchor
# and wire pins to remove any self-expected pin ambiguity.
after("    roster_pin=H((root/'transport.roster').read_bytes())\n",'''    canonical_roster_body=b'SRAMRC02'+anchor+scope+le(epoch)+bytes([len(wires)])+roster
    canonical_roster=canonical_roster_body+H(canonical_roster_body)
    assert canonical_roster==(root/'transport.roster').read_bytes()
    assert roster_pin==H(canonical_roster)
''')
before("    empty=qry();check(empty['committedSlots']==0",
'''    # Fixed repeated bytes are explicitly synthetic test-only nonce/salts,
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
''')
before("    deny('unprovisioned slot refuses no output'",
'''    bd('empty configured receipt refuses entire preview','7')
''')
before("    tests=[\n",
'''    batch_before=(inv(root),f.snapshot())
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
''')
before('        pending.unlink()',
'''        bd('unknown pending '+('route'if lockroot==root else'endpoint')+' refuses without cleanup','7')
''')
before("            fcntl.flock(l,fcntl.LOCK_UN)",
'''            bd('real lock contention '+('route'if lockroot==root else'endpoint')+' refuses unchanged','7')
''')
before("    path.write_bytes(raw)\n    # Restore only the earlier test-created synthetic images",
'''    bd('corrupt hidden historical signature refuses whole batch','7')
''')
before("    assert f.revoke('sender')==2",
'''    expired=bq([22]);check(expired['historicalReceiptSignaturesVerified']==1 and expired['currentAuthority']is False,'batch expired historical proof remains exact signed evidence, never current')
''')
before("    f.install('recipient');rev2=",
'''    bd('new observed but not installed signed floor refuses preview','7')
''')
before("    j=qry(r=rev2,pin0=pin2);check(all",
'''    bd('old expected signed floor after install refuses preview','7')
''')
before("    assert f.revoke('recipient')==3",
'''    revoked=bq([7,22],r=rev2,pin0=pin2);check(revoked['root']==b2['root'] and revoked['anchorConfirmed']is False,'batch active recipient with newly installed sender revoke: exact same historical root, no current authority')
''')
before("    f.install('recipient');rev3=",
'''    bd('newer observed recipient revoke floor refuses stale preview','7',r=rev2,pin0=pin2)
''')
before("    # scan every actual successful response",
'''    bd('newest exact revoked recipient floor refuses preview','7',r=rev3,pin0=pin3)
    assert all(v not in out and v.hex().encode() not in out for out in batch_outputs for v in batch_private_markers if len(v)>=16)
    assert all(not any(k in out for k in (b'proofSha256',b'wireSha256',b'ledgerSha256',b'rosterSha256',b'signature',b'salt',b'nonce',b'slot',b'siblings',b'workspaceId',b'taskId')) for out in batch_outputs)
    check(True,'actual batch outputs contain only typed aggregate root/count and false authority; no private material')
''')
rep("'legacyQueryCalls':counts['query']-sum(selected_counts.values()),'legacySuccessfulQueries':len(outputs)-len(selected_outputs)",
''' 'batchNativeQueryCounts':batch_counts,'batchSuccessfulQueries':len(batch_outputs),'exactIndependentHistoricalReceiptSignatureAndMembershipOracle':True,'legacyQueryCalls':counts['query']-sum(selected_counts.values())-sum(batch_counts.values()),'legacySuccessfulQueries':len(outputs)-len(selected_outputs)-len(batch_outputs)''')
ast.parse(s)
assert not a.output.exists()
with a.output.open('x')as out:out.write(s)
print(hashlib.sha256(a.output.read_bytes()).hexdigest())
