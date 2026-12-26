#!/usr/bin/env python3
"""Native v3 integration QA: exact previously reviewed dot relay, independently
provisioned synthetic endpoints only. Never print captured keys/plaintext,
private receipts/salts, raw relay frames or private state hashes.
"""
import argparse,json,os,stat,tempfile,time,statistics,selectors,signal,shutil
from pathlib import Path
from support import *
from provision_oracle import provision,admin,history,freshness,partition,scope_vs_registry,endpoint_state
ROLE_NAMES=('sender','recipient','worker')
STEPS=((1,0,1,1,1,1,0),(2,1,0,1,1,2,1),(3,1,2,2,1,1,0),
       (4,2,1,2,1,2,3),(5,2,1,2,2,5,4),(6,1,2,2,2,6,5),
       (7,1,0,1,2,5,2),(8,0,1,1,2,6,7))
RELAY_SHA='00adbfe80abd629d34adece8fccf986ef63606010495f6e05fed3c086b6d9fe7'
TASK=b'SECRET-LAB-SYNTHETIC-HASH-INPUT-V1'
def unique_image(root,magic):
    """Locate bounded canonical synthetic provisioning image, including inside
    one private state wrapper. No arbitrary local file reads."""
    hits=[]
    for p in sorted(root.iterdir()):
        if not p.is_file() or p.is_symlink() or p.stat().st_size>4*1024*1024:continue
        raw=p.read_bytes();at=raw.find(magic)
        if at<0:continue
        if magic==b'SECPRV03':
            assert len(raw)-at>=139
            n,k=raw[at+136],int.from_bytes(raw[at+137:at+139],'little')
            size=139+32*n+176*k+32
        elif magic==b'SECADM03':size=120
        else:raise AssertionError('unsupported magic')
        x=raw[at:at+size]
        if len(x)==size and S(x[:-32])==x[-32:]:hits.append(x)
    assert hits and len(set(hits))==1,'unique canonical provision/admin image not found'
    return hits[0]

def replace_delivery(path,data):
    """Only synthetic ingress message/freshness files, never endpoint state."""
    assert path.name.startswith('message-') or path.name in ('freshness.bin','registry-update.bin','challenge.request')
    if path.exists():
        assert path.is_file() and not path.is_symlink()
        path.unlink()
    safe_write(path,data)

class Review:
    def __init__(self,bin_,bin_sha,relay,outer,mode):
        self.bin=artifact(bin_,bin_sha);self.bin_sha=bin_sha;self.relay=relay;self.outer=outer
        self.mode=mode;self.now=1000;self.calls=0;self.timings=[];self.records=[];self.logs=[];self.public=[]
        self.checks=[]
        self.roots={r:Path(tempfile.mkdtemp(prefix='secret-ivy003-qa-'+r+'-',dir='/tmp'))for r in ROLE_NAMES}
        self.admin=Path(tempfile.mkdtemp(prefix='secret-ivy003-qa-admin-',dir='/tmp'))
        for p in [self.admin,*self.roots.values()]:assert stat.S_IMODE(p.stat().st_mode)==0o700
        self.private=[];self.receipts={};self.raw={};self.plain={};self.nonces=set();self.salts=set();self.previous_fresh={};self.controls=set();self.challenges=set();self.fresh_cert_count=0
    def ck(self,name,ok):
        assert ok,name;self.checks.append(name)
    def time_arg(self):
        return [str(self.now)] if self.mode=='lab' else []
    def exec(self,args,label,expected=True):
        p,ms=call(self.bin,args)
        self.calls+=1;self.timings.append(ms);self.logs.extend([p.stdout,p.stderr])
        if expected:
            self.ck(label+':exit',p.returncode==0)
            try:r=json.loads(p.stdout)
            except Exception:raise AssertionError(label+':invalid JSON') from None
            self.ck(label+':ok',r.get('ok') is True)
            for k in ('anchorConfirmed','networkContacted','walletUsed','productionAuthenticated','apiDeployed','fullWorkspaceRollbackProtected','synced'):
                if k in r:self.ck(label+':'+k,r[k] is False)
            self.records.append((label,p.returncode))
            return r
        self.ck(label+':refused',p.returncode==2 and not p.stdout.strip())
        self.records.append((label,p.returncode))
        return None
    def endpoint(self,role,action,slot='-',expected=True):
        return self.exec([f'--synthetic-endpoint-v3-{self.mode}',self.roots[role],action,slot,*self.time_arg()],role+':'+action+':'+str(slot),expected)
    def crash_hold(self,role,action,slot,label):
        """Actual lab SIGKILL only, isolated separate endpoint; no process
        kill except this exact subprocess after its advertised barrier."""
        assert self.mode=='lab'
        args=[str(self.bin),'--synthetic-endpoint-v3-lab',str(self.roots[role]),action,str(slot),str(self.now)]
        start=time.monotonic_ns()
        proc=subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        self.calls+=1
        try:
            sel=selectors.DefaultSelector();sel.register(proc.stdout,selectors.EVENT_READ)
            assert sel.select(12),'native crash barrier timeout'
            sel.close();raw=proc.stdout.readline();self.logs.append(raw)
            marker=json.loads(raw)
            assert marker=={'labOnlyCrashBarrier':label},'wrong native crash barrier'
            assert proc.poll() is None
            proc.kill();proc.wait(timeout=5)
            self.ck(role+':'+action+':actual-sigkill',proc.returncode==-signal.SIGKILL)
        finally:
            if proc.poll() is None:proc.kill();proc.wait(timeout=5)
            self.logs.append(proc.stdout.read());self.logs.append(proc.stderr.read())
            self.timings.append((time.monotonic_ns()-start)/1e6)
    def persisted_wire(self,role,slot):
        """Read exact complete authenticated message from private synthetic
        durable endpoint image after lost delivery, not external wire slot."""
        b=(self.roots[role]/'endpoint.state').read_bytes();off=0;hits=[]
        while True:
            at=b.find(b'SECRETV1',off)
            if at<0:break
            off=at+1
            if len(b)-at<232:continue
            try:m=decode_header(b[at:at+152])
            except Exception:continue
            size=232+m['length']
            if size>32768 or len(b)-at<size:continue
            if bytes.fromhex(m['ids'][2])==bytes([128+slot])*16:
                hits.append(b[at:at+size])
        assert hits and len(set(hits))==1,'persisted outbox wire missing or inconsistent'
        return hits[0]
    def manager(self,role,action='issue',expected=True):
        return self.exec([f'--synthetic-endpoint-v3-admin-{self.mode}',self.admin,self.roots[role],action,*self.time_arg()],role+':admin:'+action,expected)
    def snap(self):
        return {r:inventory(p)for r,p in {**self.roots,'admin':self.admin}.items()}
    def unchanged(self,before,label):
        self.ck(label+':all-paths-modes-inodes-mtime-exact',before==self.snap())
    def status(self,role):
        b=self.snap();x=self.endpoint(role,'status');self.unchanged(b,role+':status-physically-readonly');return x
    def private_state(self):
        self.private=[endpoint_state((self.roots[r]/'endpoint.state').read_bytes())['provision']for r in ROLE_NAMES]
        self.admin_prov=admin(unique_image(self.admin,b'SECADM03'))
        self.ck('admin-signing-key-independent',self.admin_prov['seed'] not in {p['seed']for p in self.private})
        ad=(self.admin/'admin.anchor').read_bytes();expected=b'SECADA03'+self.admin_prov['workspace']+self.admin_prov['public']+self.private[0]['genesis']
        self.ck('admin-immutable-anchor-exact',len(ad)==120 and ad==expected+S(expected));self.public.append(ad)
        self.partition=partition(self.private,self.admin_prov['public'],self.private[0]['genesis'])
        self.ck('exact-four-directional-pairs',self.partition['pairDirections']==4)
        self.ck('private-identity-roots-distinct',len({p['member']for p in self.private})==3 and len({self.roots[r].stat().st_ino for r in ROLE_NAMES})==3)
        self.ck('private-files-mode-0600',all(stat.S_IMODE((self.roots[r]/'endpoint.state').stat().st_mode)==0o600 for r in ROLE_NAMES))
        for role,pr in zip(ROLE_NAMES,self.private):
            path=self.roots[role]/'endpoint.anchor';raw=path.read_bytes()
            expected=b'SECANC03'+pr['workspace']+pr['admin']+pr['genesis']+pr['member']
            self.ck(role+':immutable-anchor-exact',len(raw)==136 and raw==expected+S(expected) and not path.is_symlink())
            self.public.append(raw)
        self.ck('three-different-identity-anchors',len({(self.roots[r]/'endpoint.anchor').read_bytes()for r in ROLE_NAMES})==3)
        h=[endpoint_state((self.roots[r]/'endpoint.state').read_bytes())['history']for r in ROLE_NAMES]
        self.ck('three-identical-signed-genesis-histories',len(h)==3 and h[0]==h[1]==h[2] and len(h[0])==1)
        self.ck('independent-public-registry-bindings',scope_vs_registry(self.private,h[0]))
    def donor_state_control(self):
        # Copy only our own fresh synthetic recipient tree. Replace only
        # state (not its separately installed anchor) with a different valid
        # sender's image. No existing endpoint is ever altered.
        clone=Path(tempfile.mkdtemp(prefix='secret-ivy003-qa-donor-',dir='/tmp'))
        shutil.copytree(self.roots['recipient'],clone,copy_function=shutil.copy2,symlinks=True,dirs_exist_ok=True)
        assert clone.is_dir() and not clone.is_symlink() and stat.S_IMODE(clone.stat().st_mode)==0o700
        target=clone/'endpoint.state';assert target.is_file() and not target.is_symlink()
        donor=(self.roots['sender']/'endpoint.state').read_bytes()
        assert endpoint_state(donor)['provision']['member']!=endpoint_state(target.read_bytes())['provision']['member']
        target.unlink();safe_write(target,donor)
        safe_write(clone/'.secret.pending',donor)
        self.ck('donor-state-immutable-recipient-anchor',(clone/'endpoint.anchor').read_bytes()==(self.roots['recipient']/'endpoint.anchor').read_bytes())
        original=self.snap()
        for action in ('status','recover'):
            before=inventory(clone)
            self.exec([f'--synthetic-endpoint-v3-{self.mode}',clone,action,'-',*self.time_arg()],'donor-state-refusal:'+action,False)
            self.ck('donor-state-refusal:'+action+':full-physical-inventory-unchanged',inventory(clone)==before)
        # Separate initialized synthetic clones, not original state.
        for case in ('missing','corrupt','foreign'):
            other=Path(tempfile.mkdtemp(prefix='secret-ivy003-qa-anchor-'+case+'-',dir='/tmp'))
            shutil.copytree(self.roots['recipient'],other,copy_function=shutil.copy2,symlinks=True,dirs_exist_ok=True)
            ap=other/'endpoint.anchor';raw=ap.read_bytes();ap.unlink()
            if case=='corrupt':safe_write(ap,raw[:-1]+bytes([raw[-1]^1]))
            if case=='foreign':safe_write(ap,(self.roots['sender']/'endpoint.anchor').read_bytes())
            for action in ('status','recover'):
                before=inventory(other)
                label='anchor-'+case+':'+action
                self.exec([f'--synthetic-endpoint-v3-{self.mode}',other,action,'-',*self.time_arg()],label,False)
                self.ck(label+':all-paths-unchanged',inventory(other)==before)
        self.unchanged(original,'donor-state-control-original-three-roots')
    def pending_admin_control(self):
        self.endpoint('sender','challenge-send',1)
        p=self.admin/'.secret.pending'
        committed=(self.admin/'admin.state').read_bytes()
        safe_write(p,committed)
        before=self.snap()
        s=self.exec([f'--synthetic-endpoint-v3-admin-{self.mode}',self.admin,'-','status',*self.time_arg()],'admin-pending-status')
        self.ck('admin-status-pending-not-removed',p.is_file() and s.get('recoveredPending') is False)
        self.unchanged(before,'admin-pending-status')
        self.manager('sender',expected=False);self.unchanged(before,'admin-pending-blocks-issue')
        self.exec([f'--synthetic-endpoint-v3-admin-{self.mode}',self.admin,'worker','revoke',*self.time_arg()],'admin-pending-revoke',False)
        self.unchanged(before,'admin-pending-blocks-revoke')
        yes=self.exec([f'--synthetic-endpoint-v3-admin-{self.mode}',self.admin,'-','recover',*self.time_arg()],'admin-explicit-recover')
        after=self.snap();self.ck('admin-explicit-recover-only-temp',yes.get('recoveredPending') is True and not p.exists())
        for role in ROLE_NAMES:self.ck(role+':admin-recovery-unchanged',before[role]==after[role])
        a=dict(before['admin']);b=dict(after['admin']);a.pop('.');b.pop('.');a.pop('.secret.pending')
        self.ck('admin-explicit-recover-preserves-all-other-files',a==b and committed==(self.admin/'admin.state').read_bytes())
    def rotate_revoke(self):
        # Completed-archive replay stays readable while new work must use
        # the latest registry and credentials. Actual synthetic native
        # coordinator, not an oracle-fabricated revocation.
        old=self.private[:]
        # The sender's pair is unrelated to worker rotation. Even a truly
        # fresh old signed challenge on that unchanged endpoint must be
        # cleared by the coordinator's known new credential generation.
        self.prepare('sender','send',8)
        self.ck('pre-rotation-old-ticket-pending',self.status('sender').get('challengePending') is True)
        self.now+=1
        self.exec([f'--synthetic-endpoint-v3-rotate-{self.mode}',self.admin,*self.roots.values(),'worker',*self.time_arg()],'rotate:worker')
        self.private=[endpoint_state((self.roots[r]/'endpoint.state').read_bytes())['provision']for r in ROLE_NAMES]
        p=self.private[2]
        self.ck('rotation-worker-fresh-public-and-seed',len(p['public'])==2 and p['public'][0]==old[2]['public'][0] and p['public'][-1]!=old[2]['public'][-1] and p['seed']!=old[2]['seed'])
        self.ck('rotation-other-identities-unchanged',all(self.private[i]['seed']==old[i]['seed'] and self.private[i]['public']==old[i]['public']for i in (0,1)))
        self.ck('rotation-historic-pairs-and-exact-scope',partition(self.private,self.admin_prov['public'],p['genesis'])['crossEndpointKeyIsolation'])
        self.ck('rotation-clears-unchanged-peer-pending-ticket',self.status('sender').get('challengePending') is False)
        before=self.snap();self.endpoint('sender','send',8,False);self.unchanged(before,'rotation-cleared-old-ticket-refuses-replay')
        _,_,_,sender_rows=self.prepare('sender','send',8)
        self.ck('unaffected-peer-current-signed-revision-two',len(sender_rows)==2)
        resend=self.endpoint('sender','send',8)
        self.ck('unaffected-peer-fresh-idempotent-retry',resend.get('duplicate') is True and resend.get('wireSha256')==H(self.raw[8]) and resend.get('authenticatedMessages')==4)
        role='recipient'
        _,_,h,rows=self.prepare(role,'receive',5,install=False)
        self.ck('rotation-actual-signed-registry-two',len(rows)==2)
        self.ck('rotation-new-public-registry-scope',scope_vs_registry(self.private,rows))
        mid=self.status(role)
        if mid['installedRevision']<mid['requiredRevision']:
            self.ck('rotation-learned-floor-before-install',mid['requiredRevision']==2 and mid['installedMatchesRequired'] is False)
            before=self.snap();self.endpoint(role,'receive',5,False);self.unchanged(before,'learned-higher-floor-refuses-old-wire')
        root=self.roots[role];rp=root/'registry-update.bin'
        original=rp.read_bytes();rp.unlink()
        before=self.snap();self.endpoint(role,'install',expected=False);self.unchanged(before,'missing-signed-registry-update')
        replace_delivery(rp,original);self.endpoint(role,'install')
        before=self.snap();self.endpoint(role,'receive',5,False);self.unchanged(before,'old-generation-authenticated-wire-refused')
        self.ck('rotation-preserved-receipt-history',self.status(role)['authenticatedMessages']==8)
        self.now+=1
        self.exec([f'--synthetic-endpoint-v3-admin-{self.mode}',self.admin,'worker','revoke',*self.time_arg()],'revoke:worker')
        _,_,_,rows=self.prepare(role,'receive',5,install=False)
        self.ck('revocation-actual-signed-registry-three',len(rows)==3 and rows[-1]['members'][p['member']][-1])
        self.ck('revocation-removed-active-directions',all(p['member']not in coord for coord in rows[-1]['pairs']))
        mid=self.status(role)
        self.ck('revocation-known-required-before-install',mid['requiredRevision']==3)
        before=self.snap();self.endpoint(role,'receive',5,False);self.unchanged(before,'revocation-stale-installed-context-refused')
        self.endpoint(role,'install')
        before=self.snap();self.endpoint(role,'receive',5,False);self.unchanged(before,'revoked-remote-payload-refused')
        self.ck('revocation-no-duplicate-effect-and-batch-preserved',self.status(role)['authenticatedMessages']==8)
        self.prepare('worker','send',5)
        before=self.snap();self.endpoint('worker','send',5,False);self.unchanged(before,'revoked-local-endpoint-send-refused')
        before=self.snap();self.exec([f'--synthetic-endpoint-v3-admin-{self.mode}',self.admin,'worker','revoke',*self.time_arg()],'repeat-revocation-refused',False);self.unchanged(before,'repeat-revocation')
        last=self.status('worker')
        self.ck('revoked-historical-status-readable',last.get('roleActive') is False and last.get('localCredentialMatches') is False and last.get('authenticatedMessages')==4)
        self.rotation_old_tokens=[p['seed']for p in old]+[v[0]for p in old for v in p['pairs'].values()]
    def get_priv(self,role):
        return self.private[ROLE_NAMES.index(role)]
    def prepare(self,role,action,slot='-',expect=True,install=True):
        self.now+=1
        p=self.roots[role]
        self.endpoint(role,'challenge-'+action,slot)
        request=(p/'challenge.request').read_bytes();self.public.append(request)
        d=self.get_priv(role)
        assert len(request)==106 and request[:8]==b'SECREQ03'
        assert request[8:24]==d['workspace'] and request[24:40]==d['member'] and request[40:72]==d['genesis']
        assert request[72]=={'send':1,'receive':2,'batch':3}[action] and request[73]==(0 if slot=='-' else int(slot)) and any(request[74:106])
        ch=request[74:106];assert ch not in self.challenges;self.challenges.add(ch)
        self.manager(role)
        f=(p/'freshness.bin').read_bytes();h=(p/'registry-update.bin').read_bytes()
        self.public.extend([f,h])
        rows=history(h,d['admin'],d['workspace'],d['genesis'])
        tick=self.now if self.mode=='lab' else int(time.time())
        cert=freshness(f,d['admin'],d['workspace'],d['member'],d['genesis'],rows[-1]['pin'],rows[-1]['revision'],request[74:106],tick)
        self.fresh_cert_count+=1
        self.ck(role+':signed-registry-and-endpoint-challenge',True)
        if expect and self.mode=='lab':
            # Forged signature/cross-workspace/cross-endpoint and old
            # challenge certificates must fail without changing any state.
            tests=[]
            if 'fresh-signature' not in self.controls:
                tests.append(('fresh-signature',f[:-1]+bytes([f[-1]^1])))
            if role in self.previous_fresh and 'stale-challenge' not in self.controls:
                tests.append(('stale-challenge',self.previous_fresh[role]))
            if 'cross-endpoint' not in self.controls:
                other=next((v for k,v in self.previous_fresh.items()if k!=role),None)
                if other is not None:tests.append(('cross-endpoint',other))
            for name,bad in tests:
                replace_delivery(p/'freshness.bin',bad)
                before=self.snap();self.endpoint(role,'expect',expected=False);self.unchanged(before,name)
                self.controls.add(name)
            if tests:replace_delivery(p/'freshness.bin',f)
        self.previous_fresh[role]=f
        if expect:self.endpoint(role,'expect')
        if install and self.mode=='lab' and 'registry-signature' not in self.controls:
            bad=h[:-1]+bytes([h[-1]^1]);replace_delivery(p/'registry-update.bin',bad)
            before=self.snap();self.endpoint(role,'install',expected=False);self.unchanged(before,'registry-signature')
            replace_delivery(p/'registry-update.bin',h);self.controls.add('registry-signature')
        if install:self.endpoint(role,'install')
        return (request,f,h,rows)
    def authenticate(self,i,s,r,t,seq,k,c,raw):
        a,b=self.private[s],self.private[r];coord=(a['member'],b['member'],len(a['public']),len(b['public']))
        key,z=a['pairs'][coord];assert b['pairs'][coord]==(key,z)
        md,plain=verify_wire(raw,a['public'][-1],key)
        ids=list(map(bytes.fromhex,md['ids']))
        assert ids==[a['workspace'],bytes([96+t])*16,bytes([128+i])*16,a['member'],b['member'],bytes([128+c])*16 if c else bytes(16)] and a['workspace']==b['workspace']
        assert md['seq']==seq and md['kind']==k
        assert ids[2] not in {bytes.fromhex(v['ids'][2])for v in getattr(self,'metas',{}).values()}
        if c:assert ids[5]==bytes.fromhex(self.metas[c]['ids'][2])
        else:assert ids[5]==bytes(16)
        if t==1:
            if 1 in getattr(self,'metas',{}):assert ids[1]==bytes.fromhex(self.metas[1]['ids'][1])
        elif 3 in getattr(self,'metas',{}):assert ids[1]==bytes.fromhex(self.metas[3]['ids'][1])
        n=bytes.fromhex(md['nonce']);assert n not in self.nonces;self.nonces.add(n)
        if k==1:assert plain==TASK
        elif k==2:assert plain==b'SECAK001'+S(self.plain[c])
        elif k==5:assert plain==b'SECRS001'+S(TASK)
        elif k==6:
            v=verify_receipt(md,plain,self.raw[c],a['public'][-1]);assert v['salt'] not in self.salts
            self.salts.add(v['salt']);self.receipts[i]=v
        self.plain[i]=plain;self.raw[i]=raw;self.metas[i]=md
        self.ck(f'wire-{i}:independent-signature-aead-correlation',True)
    def run(self):
        self.exec([f'--synthetic-endpoint-v3-provision-{self.mode}',self.admin,*self.roots.values(),*self.time_arg()],'provision')
        self.private_state();self.metas={}
        self.donor_state_control()
        for r in ROLE_NAMES:self.status(r)
        if self.mode=='lab':
            self.pending_admin_control()
            before=self.snap();self.endpoint('sender','send',1,False);self.unchanged(before,'missing-freshness')
            before=self.snap();self.endpoint('worker','challenge-send',1,False);self.unchanged(before,'wrong-role-action')
        with Relay(self.relay,RELAY_SHA,self.outer) as rel:
            self.ck('empty-slot-refuses',rel.transfer(2,1)==(3,b''))
            for i,s,r,t,seq,k,c in STEPS:
                sn,rn=ROLE_NAMES[s],ROLE_NAMES[r]
                self.prepare(sn,'send',i)
                if i==1 and self.mode=='lab':
                    # Actual expiry of signed endpoint floor, even if no
                    # revocation update or replacement message is present.
                    self.now+=61
                    before=self.snap();self.endpoint(sn,'send',i,False);self.unchanged(before,'expired-signed-freshness-ticket')
                    self.prepare(sn,'send',i)
                    # Kill after durable sender commit but before public
                    # relay transmission. Fresh signed retry must return
                    # the exact already-committed packet, not reseal it.
                    self.crash_hold(sn,'send-hold',i,'afterEndpointCommit')
                    prior=self.persisted_wire(sn,i)
                    self.ck('lost-send:relay-still-empty',rel.transfer(2,i)==(3,b''))
                    self.ck('lost-send:one-authenticated-event',self.status(sn).get('authenticatedMessages')==1)
                    self.prepare(sn,'send',i)
                    sent=self.endpoint(sn,'send',i)
                    self.ck('lost-send:exact-retry-not-resealed',(self.roots[sn]/f'message-{i}.bin').read_bytes()==prior)
                    self.ck('lost-send:exactly-one-effect',self.status(sn).get('authenticatedMessages')==1)
                    before=self.snap();self.endpoint(sn,'send',i,False);self.unchanged(before,'consumed-ticket-no-reuse')
                else:
                    sent=self.endpoint(sn,'send',i)
                wire=(self.roots[sn]/f'message-{i}.bin').read_bytes()
                self.authenticate(i,s,r,t,seq,k,c,wire);self.public.append(wire)
                if 'wireSha256'in sent:self.ck(f'wire-{i}:send-sha',sent['wireSha256']==H(wire))
                self.ck(f'wire-{i}:relay-put',rel.transfer(1,i,wire)==(0,b''))
                if i==1:
                    self.ck('duplicate-relay-exact',rel.transfer(1,i,wire)==(1,b''))
                    bad=wire[:-1]+bytes([wire[-1]^1])
                    self.ck('relay-changed-slot-conflict',rel.transfer(1,i,bad)==(2,b''))
                    self.prepare(rn,'receive',i)
                    ingress=self.roots[rn]/f'message-{i}.bin';replace_delivery(ingress,bad)
                    before=self.snap();self.endpoint(rn,'receive',i,False);self.unchanged(before,'bad-signature-refused')
                    # Fresh challenge for valid unmodified wire; no assumption
                    # whether the refusal consumed an authorization.
                status,received=rel.transfer(2,i)
                self.ck(f'wire-{i}:relay-get-exact',status==0 and received==wire)
                replace_delivery(self.roots[rn]/f'message-{i}.bin',received)
                self.prepare(rn,'receive',i)
                if i==2 and self.mode=='lab':
                    self.crash_hold(rn,'receive-hold',i,'afterEndpointCommit')
                    self.ck('lost-receive-ack:one-effect',self.status(rn).get('authenticatedMessages')==2)
                    self.ck('lost-receive-ack:durable-wire-exact',self.persisted_wire(rn,i)==received)
                    self.ck('lost-receive-ack:relay-retry-bytes',rel.transfer(2,i)==(0,received))
                    self.prepare(rn,'receive',i)
                    result=self.endpoint(rn,'receive',i)
                    self.ck('lost-receive-ack:still-one-effect',self.status(rn).get('authenticatedMessages')==2)
                else:
                    result=self.endpoint(rn,'receive',i)
                if 'wireSha256'in result:self.ck(f'wire-{i}:receive-sha',result['wireSha256']==H(wire))
            end={r:self.status(r)for r in ROLE_NAMES}
            self.ck('role-message-counts-original-4-8-4',[end[r].get('authenticatedMessages')for r in ROLE_NAMES]==[4,8,4])
            self.ck('two-signed-mock-receipts',set(self.receipts)=={6,8})
            # Full task lifecycle visible in status, but only synthetic scope.
            self.ck('parent-receipted',end['sender'].get('parentStatus')=='Receipted' and end['recipient'].get('parentStatus')=='Receipted')
            self.ck('child-receipted',end['recipient'].get('childStatus')=='Receipted' and end['worker'].get('childStatus')=='Receipted')
            self.prepare('recipient','batch')
            batch=self.endpoint('recipient','batch')
            # Actual native field/domain checked under release contract once frozen.
            cold={}
            for r in ROLE_NAMES:
                cold[r]=endpoint_state((self.roots[r]/'endpoint.state').read_bytes())
                n=ROLE_NAMES.index(r)
                expected=[(i,1 if s==n else 2)for i,s,d,*_ in STEPS if n in(s,d)]
                rows=cold[r]['entries']
                assert len(rows)==len(expected)
                for row,(slot,direction) in zip(rows,expected):
                    assert row['direction']==direction and row['raw']==self.raw[slot]
                    assert row['registry']==cold[r]['installedPin']
                self.ck(r+':cold-exact-ordered-encrypted-journal',True)
            b=cold['recipient']['batch'];assert b and b['count']==2
            # Batch salts differ from private per-receipt salts. Both stay
            # inside this QA process; verify exact original batch source.
            rr=[{**self.receipts[i],'salt':b['salts'][j]}for j,i in enumerate((6,8))]
            assert not set(b['salts'])&self.salts
            self.ck('batch-root-independent-exact',receipt_batch_root(b['domain'],rr)==b['root'])
            self.batch_report=batch;self.batch_private=[b['domain'],*b['salts']]
            self.batch_root=b['root']
            self.ck('native-batch-report-exact',batch.get('batchRoot')==b['root'].hex() and batch.get('batchCount')==batch.get('batchVerified')==2)
            self.prepare('recipient','batch')
            repeated=self.endpoint('recipient','batch')
            again=endpoint_state((self.roots['recipient']/'endpoint.state').read_bytes())['batch']
            self.ck('batch-repeat-same-private-witness',again==b and repeated.get('batchRoot')==b['root'].hex() and repeated.get('duplicate') is True)
            self.ck('recipient-post-batch-readonly',self.status('recipient').get('authenticatedMessages')==8)
            self.relayConnections=rel.connections
        self.logs.extend(rel.log)
        self.rotation_old_tokens=[]
        if self.mode=='lab':self.rotate_revoke()
        tokens=[p['seed']for p in self.private]+[self.admin_prov['seed']]+[v[0]for p in self.private for v in p['pairs'].values()]+list(self.plain.values())+list(self.salts)+self.batch_private+self.rotation_old_tokens
        privacy=scan_private(self.public+self.logs,tokens)
        self.ck('no-known-secret-plaintext-salts-in-relay-or-logs',privacy['sensitivePatternHits']==0)
        return {'schema':'secret-ivy003-independent-qa','mode':self.mode,'nativeSha256':self.bin_sha,
          'relaySha256':RELAY_SHA,'actualCalls':self.calls,'checks':len(self.checks),'checkNames':self.checks,
          'encryptedMessages':len(self.raw),'signedMockReceipts':len(self.receipts),'relayConnections':self.relayConnections,
          'separateEndpoints':self.partition,'roleCounts':[4,8,4],
          'uniqueNonces':len(self.nonces),'uniqueReceiptSalts':len(self.salts),'uniqueChallenges':len(self.challenges),'freshCertificatesVerified':self.fresh_cert_count,'privacy':privacy,
          'medianProcessMs':round(statistics.median(self.timings),3),'sumProcessMs':round(sum(self.timings),3),
          'nativeReceiptBatchVerified':True,
          'currentAnchorConfirmed':False,'walletUsed':False,'realProviders':False,'productionAuthenticated':False,
          'externalNetwork':False,'noPrivateValuesPublished':True}

def main():
    p=argparse.ArgumentParser();p.add_argument('agent');p.add_argument('agent_sha');p.add_argument('relay');p.add_argument('outer');p.add_argument('--mode',choices=['lab','runtime'],default='lab');p.add_argument('--retained-map')
    x=p.parse_args();isolated(x.outer)
    q=Review(x.agent,x.agent_sha,x.relay,x.outer,x.mode)
    if x.retained_map:
        # Private local review-only root locator file, never included in
        # aggregate receipt or attached as a public deliverable.
        safe_write(Path(x.retained_map),json.dumps({'admin':str(q.admin),**{r:str(path)for r,path in q.roots.items()}}).encode())
    print(json.dumps(q.run(),sort_keys=True),flush=True)
if __name__=='__main__':main()
