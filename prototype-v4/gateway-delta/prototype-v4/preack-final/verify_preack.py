#!/usr/bin/env python3
"""A bounded Linux integration test of the unmodified native Blood MCP/HTTP services.
Only disposable synthetic keys/tasks; no fake CAS, crash hook, debugger or relay.
The parent owns both ends of a pipe and signals only its own service subprocess.
"""
import argparse, array, contextlib, fcntl, json, os, secrets, signal
import subprocess, sys, termios, time
from pathlib import Path
from types import SimpleNamespace

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / 'crash-v4'), str(HERE.parent / 'process-qa-resume')]
from crash_run import ledger, view_bytes, PINS, BIN
from native_gateway_qa import (workspace, bounded_read, ROLES, FIXSHA, Call, MCP,
    HTTP, CREATE_TASK, TRANSITION, READ_RECEIPT, payload, payload_digest,
    assert_isolated, H)
from clients import Mcp, MODERN, wire_json


def available(fd):
    count = array.array('i', [0])
    fcntl.ioctl(fd, termios.FIONREAD, count, True)
    return count[0]


def full_pipe(fd):
    cap = fcntl.fcntl(fd, fcntl.F_GETPIPE_SZ)
    assert 4096 <= cap <= 1048576
    # Empty pipe whose only existing contents are our marker; child is idle
    # (initialize response was consumed). Never read it until child death.
    assert available(fd) == 0
    old = fcntl.fcntl(fd, fcntl.F_GETFL)
    try:
        fcntl.fcntl(fd, fcntl.F_SETFL, old | os.O_NONBLOCK)
        block = b'\xa5' * cap
        n = os.write(fd, block)
        assert n == cap and available(fd) == cap
        try:
            os.write(fd, b'X')
        except BlockingIOError:
            pass
        else:
            raise AssertionError('pipe not full')
    finally:
        fcntl.fcntl(fd, fcntl.F_SETFL, old)  # child writer is BLOCKING
    return cap


def wait_committed(w, old, wanted, attempt, mark):
    # Take the real workspace SH lock nonblocking. Acquiring that lock after
    # the target ledger replacement also waits for the server to release its
    # writer lock after the normal CAS/rename/fsync success path.
    lock = os.open(w.ws / '.secret.lock', os.O_RDONLY | os.O_NOFOLLOW)
    try:
        limit = time.monotonic() + 12
        while time.monotonic() < limit:
            try:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                time.sleep(.003)
                continue
            try:
                raw = bounded_read(w.ws / 'gateway.ledger', 524288)
                row = ledger(raw, mark)
                if wanted in row['replay']:
                    assert len(row['tasks']) == 1
                    assert set(row['replay']) == set(old['replay']) | {wanted}
                    assert row['replay'][wanted] == (
                        attempt.call.effect(), attempt.call.operation, 1, row['tasks'][0])
                    assert attempt.challenge in row['used'] and not row['pending']
                    assert not (w.ws / '.secret.pending').exists()
                    return raw, row
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)
            time.sleep(.003)
        raise AssertionError('target not durably committed by native process')
    finally:
        os.close(lock)


def kill_before_response(w, c, a, old, mark, key, *, packed=None, witness=wait_committed):
    """A full response pipe makes it physically impossible to emit an ACK."""
    rd, wr = os.pipe2(os.O_CLOEXEC)
    service = Mcp(w.mp, w.mcp_args('sender'), w.outer)
    with os.fdopen(rd, 'rb', buffering=0) as reader, os.fdopen(wr, 'wb', buffering=0) as writer:
        p = subprocess.Popen([service.binary, *service.args], stdin=subprocess.PIPE,
                             stdout=writer, stderr=subprocess.PIPE, bufsize=0)
        service.proc = p
        # The normal MCP client expects to read p.stdout. Keep ownership with
        # our context; Popen was given a distinct explicit stdout descriptor.
        p.stdout = reader
        try:
            service.init()
            cap = full_pipe(writer.fileno())
            if packed is None:
                tool, args = c.mcp(a.grant, a.request)
                packed = wire_json(dict(jsonrpc='2.0', id=2, method='tools/call',
                                   params=dict(name=tool, arguments=args, _meta=MODERN))) + b'\n'
            command = packed
            service.write(command)
            raw, committed = witness(w, old, key, a, mark)
            assert p.poll() is None and available(reader.fileno()) == cap
            p.kill()
            assert p.wait(timeout=5) == -signal.SIGKILL
            assert available(reader.fileno()) == cap
            writer.close()
            assert reader.read() == b'\xa5' * cap  # to EOF, no service bytes
            assert not p.stderr.read()
            return raw, committed, command, cap
        finally:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=5)
            p.stdin.close()
            p.stderr.close()


def initial_task(w, phase):
    task = secrets.token_bytes(16)
    sender, recipient = w.members()
    if phase == 'create':
        return Call(MCP, CREATE_TASK, task, recipient,
                    payload=payload(1, scopes=3, title='Private synthetic task',
                                    brief='Owned local crash test')), None
    original, _, _ = w.new_task(task)
    offer = payload_digest(original.payload)
    result = H(secrets.token_bytes(32))
    notice = H(secrets.token_bytes(32))
    for aud, step, ver in (
        (HTTP, payload(2, offer=offer), 1),
        (MCP, payload(4, offer=offer, progress=40, note='synthetic midpoint'), 2),
        (HTTP, payload(5, offer=offer, result=result, summary='local QA'), 3),
    ):
        z, _ = w.signed('recipient', Call(aud, TRANSITION, task, sender, version=ver, payload=step))
        assert z['mutation']['version'] == ver + 1
    return Call(MCP, TRANSITION, task, recipient, version=4,
                payload=payload(6, result=result, receipt=notice)), notice


def run(opts, phase):
    with contextlib.ExitStack() as stack:
        w = workspace(stack, opts)
        c, notice = initial_task(w, phase)
        a = w.prepare('sender', c)
        # Nothing other than the victim service is running when the cut occurs.
        w.close_processes()
        original = w.snapshot()
        mark = bounded_read(w.ws / 'gateway.anchor', 156)
        raw0 = bounded_read(w.ws / 'gateway.ledger', 524288)
        old = ledger(raw0, mark)
        key = (w.member('sender'), a.request_id)
        assert key not in old['replay'] and len(old['pending']) == 1
        raw, persisted, command, cap = kill_before_response(w, c, a, old, mark, key)
        cold = w.snapshot()
        assert all(cold[k] == original[k] for k in ('admin', *ROLES))
        assert bounded_read(w.ws / 'gateway.ledger', 524288) == raw
        # Exact signed wire replay on a newly started MCP client. Old single-use
        # challenge MUST fail without changing ANY durable file or logical row.
        m = w.mcp('sender')
        m.write(command)
        refusal = m.receive()
        assert refusal['id'] == 2 and w.denied(refusal) and w.snapshot() == cold
        # Actual idempotent retry: exactly the same application operation, ID,
        # issuer, task, payload, expected version; new normal authorization.
        mp, ma = w.signed('sender', c, a.request_id, duplicate=True)
        assert ma.call == a.call and ma.request_id == a.request_id
        assert ma.challenge != a.challenge and ma.request != a.request
        t = mp['mutation']
        assert t['id'] == c.task.hex() and t['version'] == (1 if phase == 'create' else 5)
        assert t['status'] == (1 if phase == 'create' else 5)
        assert persisted['tasks'] == [view_bytes(t)]
        http, ha = w.signed('sender', c.select(HTTP), a.request_id, duplicate=True)
        assert http['mutation'] == t and ha.call.effect() == c.effect()
        assert ha.request_id == a.request_id and ha.challenge not in (ma.challenge, a.challenge)
        end = ledger(bounded_read(w.ws / 'gateway.ledger', 524288), mark)
        assert end['tasks'] == persisted['tasks'] and end['replay'] == persisted['replay']
        assert end['used'] == persisted['used'] + [ma.challenge, ha.challenge]
        assert not end['pending']
        if notice is not None:
            assert t['receiptCommitment'] == notice.hex()
            z, _ = w.signed('recipient', Call(HTTP, READ_RECEIPT, c.task, receipt=notice))
            assert z['receipt'] == t and z['verifiedSignature'] is False and z['anchorConfirmed'] is False
        w.close_processes()
        assert w.scan_response_privacy()['sensitiveHits'] == 0
        return dict(operation=phase, priorVersion=(0 if phase=='create' else 4), finalVersion=t['version'],
                    pipeCapacity=cap, applicationResponseBytesWrittenBeforeKill=0, exitSignal='SIGKILL',
                    coldCommittedFileExact=True, oldSignedWireReplay='denied; no durable changes',
                    reauthorizedSameLogicalOperationMcp='same stored mutation',
                    reauthorizedSameLogicalOperationLoopbackHttp='same stored mutation',
                    totalTasks=len(end['tasks']), logicalRowsForTarget=1,
                    targetMutationSnapshots=1, durableReceiptNoticesForTask=(1 if notice else 0),
                    privateEndpointRootsUnchangedAcrossCommitAndKill=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--outer', required=True, help='network namespace identity before entering new namespace')
    a = ap.parse_args()
    assert __debug__
    assert_isolated(a.outer)
    opts = SimpleNamespace(outer=a.outer, **{k:BIN / ('gateway-'+k+'-final') for k in PINS},
                           **{k+'_sha':v for k,v in PINS.items()})
    result = dict(binaryPins=PINS, fixturePin=FIXSHA, transportAtCrash='native MCP stdio',
                  cases=[run(opts, phase) for phase in ('create', 'receipt-notice')],
                  environment='isolated network namespace; IPv4 loopback HTTP plus MCP stdio; synthetic identities',
                  signedOrAnchoredReceiptProven=False, encryptedIngressProven=False,
                  scope='Task-state durability and deduplication under process death. No machine power-loss or production claim.')
    print(json.dumps(result, indent=2))

if __name__ == '__main__':
    main()
