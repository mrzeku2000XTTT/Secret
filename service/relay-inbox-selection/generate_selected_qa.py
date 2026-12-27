#!/usr/bin/env python3
"""Exact source overlay of the earlier approved synthetic operator QA.
Generate only source, no runtime actions. The output preserves legacy tests.
"""
import argparse, ast, hashlib
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument('--prior',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
a=p.parse_args()
raw=a.prior.read_bytes()
assert hashlib.sha256(raw).hexdigest()=='b1e4b9a879dde5b77002697444bdb14ba9930dd3a968bedca4058fea864d4775'
s=raw.decode()
def rep(old,new):
 global s
 assert s.count(old)==1,old[:100];s=s.replace(old,new)
def before(anchor,insert):rep(anchor,insert+anchor)
def after(anchor,insert):rep(anchor,anchor+insert)
after('counts=dict(query=0,multi=0,owner=0,control=0,sealer=0);labels=[];outputs=[]\n',
'''selected_counts=dict(success=0,refused=0)
selected_outputs=[]
''')
after('    counts[kind]+=1\n',
'''    selected=kind=='query' and mode.startswith('selected-')
    if selected:selected_counts['success' if ok else 'refused']+=1
''')
rep("        assert len(r.stdout)<32768 and r.stdout.endswith(b'\\n');outputs.append(r.stdout);return json.loads(r.stdout)",
'''        assert len(r.stdout)<32768 and r.stdout.endswith(b'\\n');outputs.append(r.stdout)
        if selected:selected_outputs.append(r.stdout)
        return json.loads(r.stdout)''')
before("f=ScopedFixture(a.outer,mode='runtime',v3_path=a.fixture",
'''# Exact selected projection from the prior independent disk-byte row oracle,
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
    return (json.dumps(base,separators=(',',':'))+'\\n').encode()
''')
before("    empty=qry();check(empty['committedSlots']==0",
'''    roster_pin=H((root/'transport.roster').read_bytes())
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
''')
before("    deny('unprovisioned slot refuses no output'",
'''    check(sq('selected-summary',[7,1001])['committedSelectedSlots']==0,'selected empty summary reports only two selected pending slots')
    check(sq('selected-detail',[1001])['record']['status']=='notCommitted','selected uncommitted detail exact no fabricated metadata')
''')
before("    tests=[\n",
'''    selected_before=(inv(root),f.snapshot())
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
''')
after("    deny('different provisioned workspace/identity refused','query','inventory',root,g.roles['recipient'],scope,epoch,rev,pin,roots=(root,g.roles['recipient']))\n",
'''    sd('different independently provisioned workspace refuses','selected-detail','7',ep=g.roles['recipient'])
''')
before('        pending.unlink()',
'''        sd('unknown pending '+('route'if lockroot==root else'endpoint')+' refuses unchanged','selected-detail','7')
''')
before("            fcntl.flock(l,fcntl.LOCK_UN)",
'''            sd('real lock contention '+('route'if lockroot==root else'endpoint')+' refuses unchanged','selected-summary','7')
''')
before("    path.write_bytes(raw)\n    time.sleep",
'''    sd('bad nonselected historical signature blocks selected detail','selected-detail','7')
    sd('bad nonselected historical signature blocks selected summary','selected-summary','7,1001')
''')
before("    time.sleep(max(0,num(t1,152,8)+1-time.time()))",
'''    # Restore only the earlier test-created synthetic images after controlled
    # corruption. Native query never writes them.
    rp0=root/'transport.roster';roster_original=rp0.read_bytes()
    broken=bytearray(roster_original);broken[-1]^=1;rp0.write_bytes(broken)
    sd('bad roster checksum refuses','selected-detail','7')
    rp0.write_bytes(roster_original)
    broken=bytearray(raw);broken[-1]^=1;path.write_bytes(broken)
    sd('bad ledger checksum refuses','selected-summary','7')
    path.write_bytes(raw)
''')
before("    assert f.revoke('sender')==2",
'''    ex=sq('selected-detail',[22]);check(ex['record']['historicalReceiptVerified'] and not ex['record']['observedFreshnessCompatible'],'selected expired retained proof remains historical, incompatible now')
''')
before("    f.install('recipient');rev2=",
'''    sd('new observed but not installed signed floor refuses','selected-detail','7')
''')
before("    j=qry(r=rev2,pin0=pin2);check(all",
'''    sd('old expected signed floor after install refuses','selected-summary','7')
''')
before("    assert f.revoke('recipient')==3",
'''    sr=sq('selected-summary',[7,22],r=rev2,pin0=pin2)
    check(sr['historicallyVerifiedSelectedSlots']==2 and sr['freshnessCompatibleSelectedSlots']==0 and sr['currentAuthority']is False,'selected active recipient after sender revoke: both historical and no freshness authority')
''')
before("    f.install('recipient');rev3=",
'''    sd('recipient newer observed revoke floor refuses old selection','selected-detail','7',r=rev2,pin0=pin2)
''')
before("    # scan every actual successful response",
'''    sd('revoked recipient newest exact floor cannot selected summary','selected-summary','7',r=rev3,pin0=pin3)
    sd('revoked recipient newest exact floor cannot selected detail','selected-detail','7',r=rev3,pin0=pin3)
    check(all(not any(k in out for k in (b'ledgerSha256',b'rosterSha256',b'provisionedSlots',b'committedSlots',b'configuredWireSha256',b'workspaceIdSha256',b'taskIdSha256',b'ciphertextSha256',b'senderSignatureSha256',b'ticketSha256')) for out in selected_outputs),'selected actual responses contain no global metadata or hashed identifiers')
''')
rep("'successfulNativeQueries':len(outputs),'exactPublicMetadataHashOracle':True",
''' 'successfulNativeQueries':len(outputs),'selectedNativeQueryCounts':selected_counts,'legacyQueryCalls':counts['query']-sum(selected_counts.values()),'legacySuccessfulQueries':len(outputs)-len(selected_outputs),'selectedSuccessfulQueries':len(selected_outputs),'selectedByteExactOracle':True,'exactPublicMetadataHashOracle':True''')
ast.parse(s)
assert not a.output.exists()
with a.output.open('x') as f:f.write(s)
print(hashlib.sha256(a.output.read_bytes()).hexdigest())
