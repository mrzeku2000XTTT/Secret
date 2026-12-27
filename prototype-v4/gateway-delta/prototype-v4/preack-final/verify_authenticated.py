#!/usr/bin/env python3
"""Black-box acceptance: real encrypted task, native commit before ACK,
byte-identical cold MCP retry + independently authenticated loopback HTTP retry.
Uses baseline fixture factories, fresh native binaries and original V3 sealer.
Synthetic local identities only. Persists no keys, ciphertext or raw receipts.
"""
import argparse, contextlib, fcntl, json, os, secrets, subprocess, sys, time
from pathlib import Path

sys.dont_write_bytecode = True
from verify_preack import (workspace, bounded_read, H, Call,
    MCP, HTTP, CREATE_TASK, MODERN, wire_json, payload, payload_digest, view_bytes,
    assert_isolated, kill_before_response, ROLES, FIXSHA)
from authority_oracle import Ed25519PublicKey, receipt_sig_input


def decode(raw, mark, max_rows=8):
    # All bytes, including the extended record, stay under the real checksum.
    assert len(raw) >= 126 and raw[:12] == b'SECGWL04\x02\0\0\0'
    assert H(mark) == raw[12:44] and H(raw[:-32]) == raw[-32:]
    assert len(mark) == 156 and H(mark[:-32]) == mark[-32:]
    clock, nt, np, nu, nr = (int.from_bytes(raw[x:x+2], 'little') for x in (44,46,48,50,52))
    assert 0 < clock <= 512 and nt <= 1 and np <= 3 and nu <= 20 and nr <= max_rows
    at = 94 + clock
    end = len(raw) - 32

    def take(size):
        nonlocal at
        assert size >= 0 and at + size <= end
        old = at
        at += size
        return raw[old:at]

    tasks = [take(188) for _ in range(nt)]
    pending = [take(185) for _ in range(np)]
    spent = [take(32) for _ in range(nu)]
    assert len(spent) == len(set(spent))
    rows = {}
    for _ in range(nr):
        who, rid, effect = take(16), take(16), take(32)
        op, code, kind = take(3)
        assert (who, rid) not in rows and kind in (0, 1, 2)
        snapshot = take(188) if kind else b''
        extra = take(440) if kind == 2 else b''
        rows[who, rid] = (op, code, effect, snapshot, extra)
    assert at == end
    return dict(tasks=tasks, pending=pending, spent=spent, rows=rows)


def committed(w, old, key, attempt, mark):
    # Poll the atomic ledger replacement without taking a lock first. If we
    # took LOCK_SH too early, the actual gateway's nonblocking exclusive
    # lock could legitimately refuse the request. Wait for a target row,
    # then acquire the reader lock and independently revalidate all bytes.
    # A successful reader lock proves release of the real writer lock.
    fd = os.open(w.ws / '.secret.lock', os.O_RDONLY | os.O_NOFOLLOW)
    deadline = time.monotonic() + 15
    try:
        while time.monotonic() < deadline:
            try:
                observed = decode(bounded_read(w.ws / 'gateway.ledger', 524288), mark)
                if key not in observed['rows']:
                    time.sleep(.003)
                    continue
            except (AssertionError, OSError):
                # Rename may race lstat/open in the observational read. The
                # later locked read has no such retry or validation exception.
                time.sleep(.003)
                continue
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                time.sleep(.003)
                continue
            try:
                raw = bounded_read(w.ws / 'gateway.ledger', 524288)
                row = decode(raw, mark)
                if key in row['rows']:
                    assert set(row['rows']) == set(old['rows']) | {key}
                    assert len(row['tasks']) == 1 and not row['pending']
                    op, code, effect, task, extra = row['rows'][key]
                    assert (op, code, effect, task) == (CREATE_TASK, 1, attempt.call.effect(), row['tasks'][0])
                    assert len(extra) == 440 and attempt.challenge in row['spent']
                    assert not (w.ws / '.secret.pending').exists()
                    return raw, row
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
            time.sleep(.003)
        raise AssertionError('complete authenticated mutation was not committed')
    finally:
        os.close(fd)


def sealed(w, c, a, opts):
    exe = w.checked(opts.sealer, opts.sealer_sha)
    exp = int.from_bytes(a.request[221:229], 'little')
    assert c.operation == CREATE_TASK
    args = [str(exe), str(w.fixture.roles['sender']), c.peer.hex(), c.task.hex(),
            a.request_id.hex(), bytes(16).hex(), '1', str(exp), c.payload.hex()]
    q = subprocess.run(args, capture_output=True, timeout=10,
                       env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
    assert q.returncode == 0 and not q.stderr and 464 <= len(q.stdout) <= 131538
    raw = bytes.fromhex(q.stdout.decode('ascii').strip())
    assert raw[:8] == b'SECRETV1' and raw[44:60] == a.request_id and raw[28:44] == c.task
    assert raw[60:76] == w.member('sender') and raw[76:92] == c.peer and raw[108:116] == (1).to_bytes(8,'little')
    assert c.payload not in raw
    return raw


def line(c, a, raw):
    name, args = c.mcp(a.grant, a.request)
    args['payload'] = raw.hex()
    return wire_json(dict(jsonrpc='2.0', id=2, method='tools/call',
                    params=dict(name=name,arguments=args,_meta=MODERN))) + b'\n'


def send_http(w, c, a, raw):
    verb, uri, plain = c.http()
    body = json.loads(plain)
    body['payload'] = raw.hex()
    h = w.http('sender')
    return h.raw(h.make(verb, uri, wire_json(body), a.grant, a.request))


def receipt(w, c, a, row, wire):
    op, code, effect, task, ext = row
    assert op == CREATE_TASK and code == 1 and effect == c.effect() and len(ext) == 440
    assert ext[:32] == H(b'SECRET_GATEWAY_EXACT_DELIVERY_V1' + H(a.grant)+H(a.request)+H(wire))
    assert ext[32:40] == b'SECFRE03'
    receipt_id, pkt = ext[256:272], ext[272:]
    assert len(pkt) == 168 and pkt[:8] == b'SECRCP01' and any(receipt_id) and receipt_id!=a.request_id
    salt, ref, digest, sig = pkt[8:40],pkt[40:72],pkt[72:104],pkt[104:]
    assert ref == H(wire)
    assert digest == H(b'SECRET_RECEIPT_CANONICAL_V1'+w.fixture.a['workspace']+c.task+
                       receipt_id+a.request_id+ref+salt+w.member('sender')+c.peer)
    signer = Ed25519PublicKey.from_public_bytes(w.fixture.prov['sender']['public'][-1])
    signer.verify(sig, receipt_sig_input(digest))
    return digest.hex(),sig.hex()


def run(opts):
    with contextlib.ExitStack() as stack:
        w = workspace(stack, opts)
        phrase = ('Only this private fixture '+secrets.token_hex(14))
        c = Call(MCP, CREATE_TASK, secrets.token_bytes(16), w.member('recipient'),
                 payload=payload(1,scopes=3,title='Local acceptance',brief=phrase))
        a = w.prepare('sender', c)
        wire = sealed(w,c,a,opts)
        command = line(c,a,wire)
        assert c.payload.hex().encode() not in command and phrase.encode() not in command
        mark = bounded_read(w.ws/'gateway.anchor',156)
        key = (w.member('sender'),a.request_id)
        old = decode(bounded_read(w.ws/'gateway.ledger',524288),mark)
        assert not old['tasks'] and not old['rows'] and len(old['pending'])==1
        w.close_processes(); before = w.snapshot()
        raw, durable, wire_request, cap = kill_before_response(w,c,a,old,mark,key,packed=command,witness=committed)
        assert wire_request == command
        after = w.snapshot()
        assert all(before[k]==after[k] for k in ('admin',*ROLES))
        assert raw == bounded_read(w.ws/'gateway.ledger',524288)
        assert c.payload not in raw and phrase.encode() not in raw and wire not in raw
        digest,sig = receipt(w,c,a,durable['rows'][key],wire)
        public_proof = {
            'publicKey': w.fixture.prov['sender']['public'][-1].hex(),
            'commitment': digest, 'signature': sig,
            'signatureDomain': 'SECRET-IVY-001-RECEIPT-V1',
            'encoding': 'ASCII domain + little-endian u64(32) + commitment'
        }

        def expect(transport_result):
            r=w.success(transport_result)
            assert r['duplicate'] is True and r['anchorConfirmed'] is False
            assert r['deliveryReceiptCommitment']==digest and r['deliveryReceiptSignature']==sig
            t=r['mutation']
            assert t['version']==1 and t['status']==1 and t['id']==c.task.hex()
            assert t['offerDigest']==payload_digest(c.payload).hex()
            assert durable['tasks']==[view_bytes(t)]
            return t

        m=w.mcp('sender')
        # Same method, identical JSON-RPC id, byte-identical encrypted payload,
        # same signed admin grant, caller signature, request ID and challenge.
        m.write(wire_request)
        response=m.receive()
        assert response['id']==2
        original_mutation=expect(response)
        assert w.snapshot()==after
        # Another genuinely sealed envelope of the same task has its own
        # nonce; it is not the previously committed delivery.
        second=sealed(w,c,a,opts)
        assert second!=wire
        m.write(line(c,a,second))
        assert w.denied(m.receive()) and w.snapshot()==after
        # Never accept unencrypted typed data on the configured gateway.
        m.write(line(c,a,c.payload))
        assert w.denied(m.receive()) and w.snapshot()==after

        # HTTP signs a new audience-bound grant/request, but carries the very
        # same application request ID and original encrypted delivery.
        http=c.select(HTTP)
        ah=w.prepare('sender',http,a.request_id)
        assert ah.challenge!=a.challenge and http.effect()==c.effect()
        assert expect(send_http(w,http,ah,wire)) == original_mutation
        later=decode(bounded_read(w.ws/'gateway.ledger',524288),mark)
        assert later['rows']==durable['rows'] and later['tasks']==durable['tasks']
        assert later['spent']==durable['spent']+[ah.challenge] and not later['pending']
        # Another cold restart; no duplicate task or receipt is created by
        # a regular authenticated status read through the other protocol.
        w.close_processes()
        assert w.read('sender',c.task,transport=HTTP)==original_mutation
        w.close_processes()
        result = dict(processExit='SIGKILL',replyBytesAtDeath=0,pipeCapacity=cap,
                    authenticatedEncryptedCreate=True,coldCommittedLedgerExact=True,
                    newProcessByteIdenticalMcpReplay='same saved effect and signature; zero disk changes',
                    differentSealedDeliveryRefusedWithoutChange=True,
                    plaintextPayloadRefusedWithoutChange=True,
                    freshCrossAudienceLoopbackHttpRetry='same saved effect and signature',
                    taskCount=1,taskVersion=1,logicalRequestRowsForTarget=1,signedEffectReceiptsForTarget=1,
                    independentlyVerified='Original V3 Ed25519 receipt, bound to workspace, task, agent, peer, exact encrypted envelope and request',
                    receiptMeans='Provisioned signing member acknowledged the durable local task operation; not a separately signed recipient delivery or a Kaspa anchor',
                    plaintextPersistedInLedger=False,registeredEndpointRootsUnchangedDuringCommitAndKill=True,
                    positiveColdReadViaLoopbackHttp=True)
        if opts.public_proof is not None:
            # Separately requested local synthetic public-only proof for a
            # second verifier. No salt, raw request, path, or private key.
            dest=opts.public_proof.absolute()
            assert dest.parent.resolve(strict=True)==dest.parent
            fd=os.open(dest,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'w') as f: json.dump(public_proof,f)
        return result


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--outer',required=True)
    p.add_argument('--public-proof',type=Path,help='optional new local path for a synthetic public-key signature transcript only; not part of release evidence')
    for k in ('http','mcp','control','sealer'):
        p.add_argument('--'+k,required=True,type=Path)
        p.add_argument('--'+k+'-sha',required=True)
    a=p.parse_args();assert __debug__;assert_isolated(a.outer)
    r=run(a)
    print(json.dumps({'platform':'Linux; private network namespace with loopback only',
        'test':'Encrypted local task: crash after commit and before any MCP response byte',
        'nativeExecutableSha256':{k:getattr(a,k+'_sha')for k in ('http','mcp','control','sealer')},
        'v3FixtureSha256':FIXSHA,'results':r,'liveAuthority':False,'funds':False,'powerLossTest':False},
        indent=2))
if __name__=='__main__':main()
