#!/usr/bin/env python3
"""Independent extra synthetic native V4 controls. No raw logs, keys or packets exported."""
import argparse, contextlib, dataclasses, hashlib, json, os, secrets, subprocess, sys
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--qa',type=Path,required=True);p.add_argument('--outer',required=True)
for k in ('http','mcp','control','sealer'):
    p.add_argument('--'+k,type=Path,required=True);p.add_argument('--'+k+'-sha',required=True)
o=p.parse_args();assert __debug__
for k in ('http','mcp','control','sealer'):
    assert hashlib.sha256(getattr(o,k).read_bytes()).hexdigest()==getattr(o,k+'_sha')
sys.path.insert(0,str(o.qa/'preack-final'))
from verify_preack import workspace,Call,HTTP,MCP,CREATE_TASK,TRANSITION,payload,payload_digest,assert_isolated,bounded_read,wire_json
from verify_authenticated import decode
assert_isolated(o.outer)
checks=[]
with contextlib.ExitStack() as s:
    w=workspace(s,o)
    phrase='Independent synthetic privacy marker '+secrets.token_hex(16)
    task=secrets.token_bytes(16)
    first=Call(MCP,CREATE_TASK,task,w.member('recipient'),
               payload=payload(1,scopes=3,title='Synthetic audit',brief=phrase))
    a=w.prepare('sender',first)
    def seal(role,c,attempt,corr):
        exp=int.from_bytes(attempt.request[221:229],'little')
        args=[str(o.sealer),str(w.fixture.roles[role]),c.peer.hex(),c.task.hex(),
              attempt.request_id.hex(),corr.hex(),str(c.version+1),str(exp),c.payload.hex()]
        z=subprocess.run(args,capture_output=True,timeout=10,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
        assert z.returncode==0 and not z.stderr
        raw=bytes.fromhex(z.stdout.decode('ascii').strip())
        assert raw[92:108]==corr and c.payload not in raw
        return raw
    wire=seal('sender',first,a,bytes(16))
    def invoke(role,c,attempt,packet,extra=None):
        if c.audience==MCP:
            name,args=c.mcp(attempt.grant,attempt.request);args['payload']=packet.hex()
            if extra:args.update(extra)
            return w.mcp(role).request('tools/call',dict(name=name,arguments=args),modern=True)
        method,uri,body=c.http()
        b=json.loads(body);b['payload']=packet.hex()
        if extra:b.update(extra)
        h=w.http(role);return h.raw(h.make(method,uri,wire_json(b),attempt.grant,attempt.request))
    def deny(label,action):
        prior=w.snapshot()
        assert w.denied(action()),label
        assert w.snapshot()==prior,label+' changed state'
        checks.append(label)
    deny('caller supplied actor field refused',lambda:invoke('sender',first,a,wire,
         {'actor':w.member('recipient').hex()}))
    wrong_sign=dataclasses.replace(a,request=w.fixture.sign('recipient',a.grant,a.request_id,first.canonical(),a.challenge))
    deny('valid independent other caller signature refused',lambda:invoke('sender',first,wrong_sign,wire))
    recipient=w.fixture.prov['recipient']
    wrong_member=w.resign(a,member=w.member('recipient'),member_pk=recipient['public'][-1],
                          generation=len(recipient['public']))
    deny('owner-signed mismatched member/challenge refused',lambda:invoke('sender',first,wrong_member,wire))
    other_scope=w.resign(a,wide=False,task=secrets.token_bytes(16),permissions=2,event_mask=0,offer_scope=3)
    deny('owner-signed restricted different-task scope refused',lambda:invoke('sender',first,other_scope,wire))
    deny('MCP-specific signed binding refused on HTTP',lambda:invoke('sender',first.select(HTTP),a,wire))
    create=w.success(invoke('sender',first,a,wire))
    assert create['duplicate'] is False and create['mutation']['version']==1 and create['mutation']['status']==1
    checks.append('valid create remains usable after all identity and scope refusals')

    offer=payload_digest(first.payload)
    accept=Call(MCP,TRANSITION,task,w.member('sender'),version=1,payload=payload(2,offer=offer))
    ac=w.prepare('recipient',accept);packet=seal('recipient',accept,ac,a.request_id)
    accepted=w.success(invoke('recipient',accept,ac,packet))
    assert accepted['duplicate'] is False and accepted['mutation']['version']==2 and accepted['mutation']['status']==2
    checks.append('independent recipient valid encrypted accept transitions task once')
    prior=w.snapshot()
    w.restart('recipient',MCP)
    dup=w.success(invoke('recipient',accept,ac,packet))
    assert dup==dict(accepted,duplicate=True) and w.snapshot()==prior
    checks.append('byte-identical cold accept retry preserves same receipt and no file mutation')

    # A scoped gateway is not a V3 ordered channel. Check the explicitly
    # documented missing correlation binding on an otherwise legitimate
    # synthetic progress update. No real remote recipient/task is involved.
    progress=Call(MCP,TRANSITION,task,w.member('sender'),version=2,
                  payload=payload(4,offer=offer,progress=25,note='synthetic only'))
    ap=w.prepare('recipient',progress)
    unrelated=secrets.token_bytes(16)
    assert unrelated not in (a.request_id,ac.request_id)
    not_correlated=seal('recipient',progress,ap,unrelated)
    prior=w.snapshot()
    reply=invoke('recipient',progress,ap,not_correlated)
    if w.denied(reply):
        assert w.snapshot()==prior
        correlation='unrelated correlation refused'
    else:
        v=w.success(reply)
        assert v['duplicate'] is False and v['mutation']['version']==3 and v['mutation']['progress']==25
        correlation='unrelated correlation accepted on valid scoped task update; documented missing ordered-channel gate'
    mark=bounded_read(w.ws/'gateway.anchor',156)
    ledger=bounded_read(w.ws/'gateway.ledger',524288)
    state=decode(ledger,mark)
    assert len(state['tasks'])==1
    expected_count=3 if correlation.startswith('unrelated correlation accepted') else 2
    assert len(state['rows'])==expected_count
    assert phrase.encode() not in ledger and first.payload not in ledger and wire not in ledger and packet not in ledger
    w.close_processes()
    w.private_tokens.extend([phrase.encode(),first.payload,wire,packet,not_correlated])
    # Existing reviewer scanner checks synthetic sensitive markers against all
    # response/log content. It does not release the inspected bytes.
    privacy=w.scan_response_privacy()
    checks.append('gateway ledger excluded raw task offer and wire; native response privacy scan clean')
    print(json.dumps({'provenance':'fresh exact public PR6 executables and pinned independent QA helpers',
                      'checks':checks,'checkedGroups':len(checks),'correlationBoundary':correlation,
                      'logicalRows':expected_count,'finalTaskVersion':expected_count,
                      'exactBinarySHA256':{k:getattr(o,k+'_sha') for k in ('http','mcp','control','sealer')},
                      'externalNetwork':False,'realProviders':False,'walletUsed':False},sort_keys=True))

