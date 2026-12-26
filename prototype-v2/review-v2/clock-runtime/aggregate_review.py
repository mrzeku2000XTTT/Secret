#!/usr/bin/env python3
"""Independent aggregate Secret IVY002 native CLI QA.
Only disposable synthetic lab roots, isolated OS network namespaces, no build.
This deliberately tests cross-file application semantics, not standalone POSIX.
"""
import argparse, hashlib, json, os, pathlib, select, shutil, struct, subprocess, tempfile, time
H=pathlib.Path(__file__).resolve().parent
ROLES=('sender','recipient','worker')
S=lambda b:hashlib.sha256(b).digest()
def u16(b,p):return struct.unpack_from('<H',b,p)[0]
def u32(b,p):return struct.unpack_from('<I',b,p)[0]
def u64(b,p):return struct.unpack_from('<Q',b,p)[0]
def write_private(p,b):
    p.write_bytes(b);p.chmod(0o600)
def snapshot(p):
    # Keep in memory only, particularly runtime anchor-derived hashes.
    return {f.name:(S(f.read_bytes()),f.stat().st_mode&0o7777) for f in p.iterdir() if f.is_file()}
def read_trust(p):
    b=(p/'trust.ledger').read_bytes()
    assert b[:8]==b'SECTRS02' and b[9:25]==bytes([81])*16 and S(b[:-32])==b[-32:]
    z=u32(b,25);assert z in (16,88)
    off=29+z;anchor=b[29:off];pins=[b[off+i*32:off+(i+1)*32] for i in range(3)]
    ix=off+96;r=b[ix];pend=None
    if r:
        assert 1<=r<=3
        pend={'role':r,'old':b[ix+1:ix+33],'next':b[ix+33:ix+65]};countoff=ix+65
    else:countoff=ix+1
    count=u32(b,countoff);assert 1<=count<=16
    return {'raw':b,'mode':b[8],'anchor':anchor,'pins':pins,'pending':pend,'pendingOffset':ix,'revision':count}
def parse_journal(raw,role,mode):
    assert raw[:8]==b'SECDUR02' and raw[8]==mode and raw[9:12]==bytes(3)
    assert raw[12:28]==bytes([81])*16 and raw[28:44]==bytes([role])*16 and S(raw[:-32])==raw[-32:]
    n=u16(raw,44);k=u16(raw,46);pos=48+n;anchor=raw[48:pos];rows=[]
    for _ in range(k):
        at=u64(raw,pos+1);z=u32(raw,pos+41);d=raw[pos];pin=raw[pos+9:pos+41];pos+=45
        assert d in (1,2) and pos+z<=len(raw)-32 and z>=232
        wire=raw[pos:pos+z];assert wire[:8]==b'SECRETV1';pos+=z;rows.append({'direction':d,'at':at,'trust':pin,'wire':wire})
    assert pos==len(raw)-32
    return {'anchor':anchor,'rows':rows}
def role_journal(p,role,mode):
    return parse_journal((p/(ROLES[role-1]+'.ledger')).read_bytes(),role,mode)
def valid_anchors(tr,p):
    mode=tr['mode'];anchor=tr['anchor']
    assert anchor[:8]==(b'SECLAB02' if mode==1 else b'SECRTM02')
    for i,name in enumerate(ROLES,1):
        f=p/(name+'.ledger')
        if not f.exists():
            assert tr['pins'][i-1]==bytes(32);continue
        b=f.read_bytes();assert S(b)==tr['pins'][i-1]
        j=parse_journal(b,i,mode);a=j['anchor']
        if mode==1:
            assert len(a)==16 and a[:8]==b'SECLAB02' and 1<=u64(a,8)<=u64(anchor,8)
        else:
            assert len(a)==88 and a[:64]==anchor[:64] and (a==anchor or (u64(a,64)<=u64(anchor,64) and u64(a,80)<=u64(anchor,72)))
        assert all(row['at']<=u64(a,8 if mode==1 else 64)//(1 if mode==1 else 10**9) for row in j['rows'])
    assert tr['pending'] is None
class Harness:
    def __init__(self,args):
        self.a=args;self.bin=pathlib.Path(args.binary).resolve();self.calls=0;self.results=[];self.lab_phase_maps=[]
    def root(self):
        return tempfile.TemporaryDirectory(prefix='secret-ivy002-clock-review-',dir='/tmp')
    def argv(self,p,role,action,slot='-',now=None,mode='lab'):
        a=['unshare','-Urn',str(self.bin),'--synthetic-local-v2-'+mode,str(p),role,action,str(slot)]
        if mode=='lab':
            assert now is not None;a.append(str(now))
        elif self.a.runtime_now_arg is not None:a.append(self.a.runtime_now_arg)
        return a
    def run(self,p,role,action,slot='-',now=None,mode='lab'):
        self.calls+=1
        return subprocess.run(self.argv(p,role,action,slot,now,mode),capture_output=True,timeout=30)
    def good(self,p,role,action,slot='-',now=None,mode='lab'):
        r=self.run(p,role,action,slot,now,mode)
        # Do not print actual host output or secret-adjacent debug material.
        assert r.returncode==0,(role,action,mode,r.returncode,r.stderr.decode(errors='replace')[:150])
        v=json.loads(r.stdout)
        assert v['ok'] and v['mode']=='synthetic-local-v2-'+mode and v['networkContacted'] is False and v['walletUsed'] is False and v['anchorConfirmed'] is False and v['fullWorkspaceRollbackProtected'] is False
        return v
    def negative(self,name,p,role,action,slot='-',now=None,mode='lab'):
        before=snapshot(p);r=self.run(p,role,action,slot,now,mode)
        assert r.returncode==2 and not r.stdout,(name,r.returncode)
        assert snapshot(p)==before,(name,'durable bytes changed after refused operation')
        self.results.append({'name':name,'refused':True,'no_state_change':True})
    def init(self,p,mode='lab',now=1000):
        p.chmod(0o700)
        self.good(p,'admin','trust-init','-',now if mode=='lab' else None,mode)
        for name in ROLES:
            x=self.good(p,name,'init','-',now if mode=='lab' else None,mode)
            assert x['roleInitialized'] and x['authenticatedMessages']==0
        valid_anchors(read_trust(p),p)
    def check(self,name,fn):
        with self.root() as td:
            p=pathlib.Path(td);fn(p)
        self.results.append({'name':name,'passed':True})
    def stale_role(self,p):
        self.init(p);original=(p/'sender.ledger').read_bytes()
        self.good(p,'sender','send',1,1002)
        assert len(role_journal(p,1,1)['rows'])==1
        assert original!=(p/'sender.ledger').read_bytes()
        write_private(p/'sender.ledger',original)
        self.negative('stale complete role ledger blocks unrelated recipient status',p,'recipient','status','-',1003)
    def unrelated_role(self,p):
        self.init(p);self.good(p,'sender','send',1,1002)
        write_private(p/'worker.ledger',(p/'recipient.ledger').read_bytes())
        self.negative('unrelated role mismatch blocks sender action',p,'sender','status','-',1003)
    def bad_pending(self,p,case):
        self.init(p);t=read_trust(p);assert t['pending'] is None
        b=t['raw'];ix=t['pendingOffset'];pin=t['pins'][0];other=bytes([233])*32
        if case=='wrong_old':replacement=bytes([1])+other+bytes([234])*32
        elif case=='same_next':replacement=bytes([1])+pin+pin
        elif case=='wrong_role':replacement=bytes([4])+pin+other
        elif case=='zero_next':replacement=bytes([1])+pin+bytes(32)
        else:raise AssertionError(case)
        core=b[:ix]+replacement+b[ix+1:-32]
        write_private(p/'trust.ledger',core+S(core))
        self.negative('checksum-valid malformed pending: '+case,p,'recipient','status','-',1001)
    def third_pending(self,p):
        self.init(p);old=(p/'sender.ledger').read_bytes()
        self.good(p,'sender','send',1,1002);t=read_trust(p)
        ix=t['pendingOffset'];core=t['raw'][:ix]+bytes([1])+t['pins'][0]+bytes([233])*32+t['raw'][ix+1:-32]
        write_private(p/'trust.ledger',core+S(core));write_private(p/'sender.ledger',old)
        self.negative('pending role matches neither old nor new exact digest',p,'worker','status','-',1003)
    def lab_mode(self,p):
        self.init(p);self.negative('runtime CLI on lab workspace',p,'sender','status',mode='runtime')
        t=read_trust(p);assert t['mode']==1
    def malformed_unrelated_anchor(self,p):
        self.init(p)
        t=read_trust(p);f=p/'worker.ledger';b=f.read_bytes();assert b[48:56]==b'SECLAB02'
        raw=b[:56]+bytes(8)+b[64:-32];bad=raw+S(raw);write_private(f,bad)
        # Structural corruption control: modify the hash pin too. The unkeyed
        # checksum is deliberately rebuilt, so strict parse/clock gate must catch.
        idx=29+len(t['anchor'])+2*32
        core=t['raw'][:idx]+S(bad)+t['raw'][idx+32:-32]
        write_private(p/'trust.ledger',core+S(core))
        self.negative('unrelated role anchor zero despite matching stored digest',p,'sender','status','-',1001)
    def cross_role_clock(self,p):
        self.init(p);self.good(p,'sender','send',1,1010)
        assert u64(read_trust(p)['anchor'],8)==1010
        assert u64(role_journal(p,3,1)['anchor'],8)==1000
        self.negative('clock rolled back relative to another role workspace',p,'worker','status','-',1008)
        self.good(p,'worker','status','-',1011);valid_anchors(read_trust(p),p)
    def revocation(self,p):
        self.init(p);self.good(p,'sender','send',1,1002);self.good(p,'recipient','receive',1,1003)
        before=role_journal(p,2,1)['rows'][0]['wire']
        self.good(p,'admin','revoke',self.a.sender_admin_slot,1004)
        assert read_trust(p)['revision']==2
        old=self.good(p,'recipient','status','-',1005)
        assert old['authenticatedMessages']==1 and role_journal(p,2,1)['rows'][0]['wire']==before
        self.negative('revoked old exact packet cannot be reapplied live',p,'recipient','receive',1,1006)
        self.negative('revoked old sender cannot retry publication',p,'sender','send',1,1006)
    def host_clock(self,p):
        self.init(p,'runtime');t0=read_trust(p);a0=t0['anchor']
        assert t0['mode']==2 and len(a0)==88 and a0[:8]==b'SECRTM02'
        self.good(p,'sender','send',1,mode='runtime');t1=read_trust(p);a1=t1['anchor']
        assert a1[:64]==a0[:64] and u64(a1,64)>=u64(a0,64) and u64(a1,72)>=u64(a0,80) and u64(a1,80)>u64(a0,80)
        self.good(p,'recipient','receive',1,mode='runtime');t2=read_trust(p);a2=t2['anchor']
        assert a2[:64]==a1[:64] and u64(a2,64)>=u64(a1,64) and u64(a2,72)>=u64(a1,80) and u64(a2,80)>u64(a1,80)
        valid_anchors(t2,p)
        self.negative('lab CLI on runtime workspace',p,'worker','status','-',1001)
        self.negative('runtime CLI cannot activate synthetic crash hold',p,'sender','send-hold-before',1,mode='runtime')
        before=snapshot(p);self.calls+=1
        malformed=subprocess.run(self.argv(p,'worker','status',mode='runtime')+['1001'],capture_output=True,timeout=30)
        assert malformed.returncode==2 and not malformed.stdout and snapshot(p)==before
        self.results.append({'name':'runtime CLI refuses caller timestamp','refused':True,'no_state_change':True})
        # Model invalid boot identifier in the private workspace anchor only;
        # the actual host stays unchanged. Recompute local unkeyed checksum to
        # exercise the native clock guard before any authorization or writes.
        tr=read_trust(p);core=bytearray(tr['raw'][:-32]);core[29+8]^=1
        raw=bytes(core);write_private(p/'trust.ledger',raw+S(raw))
        self.negative('runtime host refuses persisted different boot tag without reanchor',p,'worker','status',mode='runtime')
    def lab_phase(self,p,label):
        t=read_trust(p);assert t['mode']==1 and len(t['anchor'])==16
        rows={}
        for i,name in enumerate(ROLES,1):
            f=p/(name+'.ledger')
            if f.exists():
                b=f.read_bytes();j=parse_journal(b,i,1)
                rows[name]={'raw_sha256':S(b).hex(),'events':len(j['rows']),'anchor_second':u64(j['anchor'],8)}
        q=t['pending'];pending=None if q is None else {'role':q['role'],'old':q['old'].hex(),'next':q['next'].hex()}
        self.lab_phase_maps.append({'label':label,'workspace_sha256':S(t['raw']).hex(),'workspace_anchor_second':u64(t['anchor'],8),'workspace_role_pins':[x.hex() for x in t['pins']],'pending':pending,'role_files':rows})
    def pending_unrelated(self,p):
        self.init(p);stale=(p/'sender.ledger').read_bytes()
        self.good(p,'sender','send',1,1002);self.good(p,'recipient','receive',1,1003)
        self.calls+=1
        proc=subprocess.Popen(self.argv(p,'recipient','send-hold-global',2,1004),stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            ready,_,_=select.select([proc.stdout],[],[],12);assert ready
            line=proc.stdout.readline();assert json.loads(line)=={'labOnlyCrashBarrier':'afterWorkspaceIntent'}
            assert proc.poll() is None
            t=read_trust(p);assert t['pending']['role']==2 and S(stale)!=t['pins'][0]
            self.lab_phase(p,'unrelated rollback pending prior')
        finally:
            if proc.poll() is None:proc.kill()
            proc.communicate(timeout=5)
        assert proc.returncode<0
        write_private(p/'sender.ledger',stale)
        self.lab_phase(p,'unrelated rollback pending tampered')
        self.negative('pending recovery refuses unrelated valid older role image',p,'admin','recover','-',1005)
        self.negative('pending status refuses unrelated valid older role image',p,'worker','status','-',1005)
    def hold(self,p,stage):
        self.init(p);prior=(p/'sender.ledger').read_bytes()
        label={1:'beforeWorkspaceIntent',2:'afterWorkspaceIntent',3:'afterRoleJournal',4:'afterWorkspaceFinalize'}[stage]
        action={1:'send-hold-before',2:'send-hold-global',3:'send-hold-journal',4:'send-hold'}[stage]
        self.calls+=1
        proc=subprocess.Popen(self.argv(p,'sender',action,1,1004),stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            ready,_,_=select.select([proc.stdout],[],[],12)
            assert ready,('hold barrier did not emit',stage)
            line=proc.stdout.readline();assert line,('hold ended without barrier',stage)
            assert json.loads(line)=={'labOnlyCrashBarrier':label}
            assert proc.poll() is None
            trust=read_trust(p);actual=(p/'sender.ledger').read_bytes()
            self.lab_phase(p,'hold '+str(stage)+' captured')
            assert not (p/'message-1.bin').exists()
            if stage==1:
                assert trust['pending'] is None and actual==prior and u64(trust['anchor'],8)==1000
            elif stage==2:
                assert trust['pending']['old']==S(prior) and trust['pending']['next']!=S(prior) and trust['pending']['role']==1 and actual==prior and u64(trust['anchor'],8)==1004
            elif stage==3:
                assert trust['pending']['old']==S(prior) and trust['pending']['next']==S(actual) and actual!=prior and u64(trust['anchor'],8)==1004
            else:
                assert trust['pending'] is None and trust['pins'][0]==S(actual) and actual!=prior and u64(trust['anchor'],8)==1004
        finally:
            if proc.poll() is None:proc.kill()
            proc.communicate(timeout=5)
        assert proc.returncode<0
        if stage in (2,3):
            self.negative('stale clock cannot mutate pending recovery stage '+str(stage),p,'admin','recover','-',1003)
            self.negative('normal mutation blocked until explicit recovery stage '+str(stage),p,'sender','send',1,1005)
        expected_count=0 if stage<3 else 1
        committed_wire=None if stage<3 else role_journal(p,1,1)['rows'][0]['wire']
        before_status=snapshot(p)
        s=self.good(p,'sender','status','-',1005)
        assert s['authenticatedMessages']==expected_count
        assert s['recovery']=={1:'none',2:'pendingOldNoTaskEffect',3:'pendingNewAlreadyCommitted',4:'none'}[stage]
        assert snapshot(p)==before_status
        if stage in (2,3):
            t_before=read_trust(p)
            recovered=self.good(p,'admin','recover','-',1005)
            assert recovered['recovery']=={2:'abortedPendingBeforeJournal',3:'finalizedAlreadyCommittedJournal'}[stage]
            assert read_trust(p)['anchor']==t_before['anchor']  # never rewind, nor invent a new event
        valid_anchors(read_trust(p),p);self.lab_phase(p,'hold '+str(stage)+' settled')
        retry=self.good(p,'sender','send',1,1006);assert retry['authenticatedMessages']==1
        raw=(p/'message-1.bin').read_bytes()
        assert raw==role_journal(p,1,1)['rows'][0]['wire']
        if committed_wire is not None:assert raw==committed_wire and retry['duplicate']
        else:assert not retry['duplicate']
        first=self.good(p,'recipient','receive',1,1007);assert first['authenticatedMessages']==1 and not first['duplicate']
        repeated=self.good(p,'recipient','receive',1,1008);assert repeated['authenticatedMessages']==1 and repeated['duplicate']
        valid_anchors(read_trust(p),p)
    def retained_exact(self,original):
        old=read_trust(original);assert old['mode']==1 and old['pending'] is not None and old['pending']['role']==1
        raw=(original/'sender.ledger').read_bytes();assert S(raw)==old['pending']['old']
        baseline=snapshot(original)
        # Status directly on the exact retained before-fix root is read-only.
        observed=self.good(original,'sender','status','-',1005)
        assert observed['recovery']=='pendingOldNoTaskEffect' and observed['authenticatedMessages']==0 and snapshot(original)==baseline
        with self.root() as path:
            p=pathlib.Path(path);p.chmod(0o700)
            for f in original.iterdir():
                assert f.is_file()
                write_private(p/f.name,f.read_bytes())
            assert snapshot(p)==baseline
            self.lab_phase(p,'retained blocker exact clone before corrected recovery')
            x=self.good(p,'admin','recover','-',1005)
            assert x['recovery']=='abortedPendingBeforeJournal'
            after=read_trust(p);assert after['pending'] is None and after['anchor']==old['anchor'] and after['pins']==old['pins']
            assert (p/'sender.ledger').read_bytes()==raw
            valid_anchors(after,p);self.lab_phase(p,'retained blocker exact clone after corrected recovery')
            y=self.good(p,'sender','send',1,1006)
            assert y['authenticatedMessages']==1 and not y['duplicate']
            j=role_journal(p,1,1);assert len(j['rows'])==1 and j['rows'][0]['wire']==(p/'message-1.bin').read_bytes()
            valid_anchors(read_trust(p),p)
        assert snapshot(original)==baseline
        self.results.append({'name':'exact retained d19ed926 pending old-state corrected decode and recovery on clone','passed':True,'retained_original_unchanged':True})
    def main(self):
        if self.a.retained_pending:
            self.retained_exact(pathlib.Path(self.a.retained_pending))
        self.check('whole-role rollback detected',self.stale_role)
        self.check('unrelated role digest validated',self.unrelated_role)
        for case in ['wrong_old','same_next','wrong_role','zero_next']:
            self.check('pending structural '+case,lambda p,c=case:self.bad_pending(p,c))
        self.check('pending physically third digest',self.third_pending)
        self.check('profile marker mode boundary',self.lab_mode)
        self.check('strict unrelated-role clock parser',self.malformed_unrelated_anchor)
        self.check('cross-role workspace wall rollback',self.cross_role_clock)
        self.check('historical replay preserved but revocation blocks new live duplicate',self.revocation)
        self.check('actual separate-process same-boot host clock',self.host_clock)
        self.check('pending recovery all-role digest binding',self.pending_unrelated)
        for stage in range(1,5):self.check('application crash barrier '+str(stage),lambda p,s=stage:self.hold(p,s))
        return {'scope':'actual integrated synthetic local CLI; no production or external contact','binary_sha256':S(self.bin.read_bytes()).hex(),'process_calls':self.calls,'checks':self.results,'lab_only_phase_maps':self.lab_phase_maps,'host_identifiers_or_times_logged':False,'full_workspace_rollback_protected':False,'live_network':False}
def main():
    a=argparse.ArgumentParser()
    a.add_argument('binary');a.add_argument('--runtime-now-arg',default=None);a.add_argument('--sender-admin-slot',default='sender');a.add_argument('--retained-pending',default=None)
    o=a.parse_args();h=Harness(o);report=h.main()
    (H/'AGGREGATE-ACTUAL.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'checks':len(report['checks']),'process_calls':report['process_calls'],'binary_sha256':report['binary_sha256']},sort_keys=True))
if __name__=='__main__':main()
