#!/usr/bin/env python3
"""Distinct native issuer controls. Disposable synthetic roots only.
No generated private key, private image hash, raw packet, or root path is reported.
The old-admin-state substitution models a late older signed observation; it
does NOT assert hostile whole-admin-root rollback resistance.
"""
import contextlib, hashlib, json, os, pathlib, struct, subprocess, tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
H=pathlib.Path(__file__).resolve().parent
S=lambda b:hashlib.sha256(b).digest()
def u64(b,p):return struct.unpack_from('<Q',b,p)[0]
def filemap(p):
    # Hashes remain in memory only; no private image fingerprints in receipt.
    return {x.name:(S(x.read_bytes()),x.stat().st_mode&0o7777,x.stat().st_mtime_ns)for x in p.iterdir()if x.is_file()}
def write(p,b):
    p.write_bytes(b);p.chmod(0o600)
def public_scope(p):
    b=(p/'endpoint.anchor').read_bytes();assert len(b)==136 and b[:8]==b'SECANC03'and S(b[:104])==b[104:]
    return b[8:24],b[24:56],b[56:88],b[88:104]
def verified_ticket(p,rev,request):
    w,admin,g,member=public_scope(p)
    f=(p/'freshness.bin').read_bytes();assert len(f)==224 and f[:8]==b'SECFRE03'and f[8:24]==w and f[24:40]==member and f[40:72]==g and u64(f,72)==rev
    assert f[112:144]==request[74:106] and u64(f,144)<u64(f,152)<=u64(f,144)+60
    c=S(b'SECRET-IVY003-REGISTRY-FRESHNESS-V1'+struct.pack('<Q',160)+f[:160])
    Ed25519PublicKey.from_public_bytes(admin).verify(f[160:],b'SECRET-IVY-001-RECEIPT-V1'+struct.pack('<Q',32)+c)
    return f
class Review:
    def __init__(self,bin):
        self.bin=pathlib.Path(bin).resolve();self.calls=0;self.checks=[]
    def run(self,args):
        self.calls+=1
        return subprocess.run(['unshare','-Urn',str(self.bin),*map(str,args)],capture_output=True,timeout=30)
    def success(self,args):
        q=self.run(args);assert q.returncode==0,('unexpected native success-path refusal',q.returncode)
        v=json.loads(q.stdout);assert v['ok'] and v['networkContacted'] is False and v['walletUsed'] is False and v['anchorConfirmed'] is False
        return v
    def refusal(self,args):
        q=self.run(args);assert q.returncode==2 and not q.stdout,('expected native refusal',q.returncode)
        # Generic endpoint reason only; logs are not retained.
        assert b'Secret synthetic endpoint refusal:'in q.stderr
    def ep(self,p,action,slot,now):return ['--synthetic-endpoint-v3-lab',p,action,slot,now]
    def adm(self,p,target,action,now):return ['--synthetic-endpoint-v3-admin-lab',p,target,action,now]
    def check(self,label,passed=True):
        assert passed,label;self.checks.append({'name':label,'passed':True})
    def main(self):
        oldumask=os.umask(0o077)
        try:
          with contextlib.ExitStack()as stack:
            roots=[pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='secret-ivy003-issuer-check-',dir='/tmp')))for _ in range(4)]
            for p in roots:p.chmod(0o700)
            admin,sender,recipient,worker=roots
            self.success(['--synthetic-endpoint-v3-provision-lab',*roots,1000])
            self.success(self.ep(sender,'challenge-send',1,1001))
            original=(sender/'challenge.request').read_bytes();assert len(original)==106 and original[:8]==b'SECREQ03' and original[72:74]==bytes([1,1])
            # Public request action substitution is rejected before admin mutation.
            wrong=bytearray(original);wrong[73]=2;write(sender/'challenge.request',wrong)
            a0=filemap(admin);t0=filemap(sender)
            self.refusal(self.adm(admin,sender,'issue',1002))
            self.check('public wrong-role slot issuance refused before private admin or endpoint writes',filemap(admin)==a0 and filemap(sender)==t0)
            # A validly shaped but forged public challenge is just an observation
            # request, not proof of endpoint authorization.
            tampered=bytearray(original);tampered[74]^=1;write(sender/'challenge.request',tampered)
            self.success(self.adm(admin,sender,'issue',1002));verified_ticket(sender,1,bytes(tampered))
            t0=filemap(sender);self.refusal(self.ep(sender,'expect','-',1003))
            self.check('authentic admin signature for wrong private pending challenge does not authorize',filemap(sender)==t0)
            write(sender/'challenge.request',original)
            # Prove routine issuer does not read endpoint.state/private provision.
            # Move it outside the endpoint root to a private temporary hold, then
            # issue only to unchanged public anchor/request; never read state bytes.
            hold=pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='secret-issuer-private-hold-',dir='/tmp')))
            hold.chmod(0o700);path=sender/'endpoint.state';stored=hold/'endpoint.state'
            os.rename(path,stored)
            try:
                self.success(self.adm(admin,sender,'issue',1004));verified_ticket(sender,1,original)
                assert not path.exists() and stored.exists()
                self.check('routine administrator issuance succeeds without access to endpoint private state')
            finally:os.rename(stored,path)
            old_admin=(admin/'admin.state').read_bytes() # opaque memory only
            self.success(self.adm(admin,'worker','revoke',1005))
            self.success(self.adm(admin,sender,'issue',1006))
            newer=verified_ticket(sender,2,original)
            current_admin=(admin/'admin.state').read_bytes()
            target_before=filemap(sender)
            # Simulate delayed older valid administrator observation using the
            # exact prior same-local-anchor lab state. Whole-root rollback itself
            # is explicitly not protected. The target already has a valid newer
            # public ticket but has NOT yet persisted it with expect.
            write(admin/'admin.state',old_admin)
            self.refusal(self.adm(admin,sender,'issue',1007))
            self.check('same-challenge late signed revision1 cannot overwrite delivered revision2 before expect',filemap(sender)==target_before and (sender/'freshness.bin').read_bytes()==newer)
            self.check('failed late target delivery may still advance local admin clock; no joint transaction claimed',(admin/'admin.state').read_bytes()!=old_admin)
            self.success(self.ep(sender,'challenge-send',1,1008))
            fresh_request=(sender/'challenge.request').read_bytes();assert fresh_request[74:106]!=original[74:106]
            target_before=filemap(sender)
            self.refusal(self.adm(admin,sender,'issue',1009))
            self.check('new endpoint challenge cannot downgrade previously delivered authenticated higher revision',filemap(sender)==target_before and (sender/'freshness.bin').read_bytes()==newer)
            # Restore latest original signed admin history for the remaining test;
            # this is a disposable lab fixture, not a recovery policy.
            write(admin/'admin.state',current_admin)
            self.success(self.adm(admin,sender,'issue',1010));verified_ticket(sender,2,fresh_request)
            self.success(self.ep(sender,'expect','-',1011))
            self.success(self.ep(sender,'install','-',1012))
            v=self.success(self.ep(sender,'status','-',1013))
            self.check('actual latest authenticated floor/history can install after refusal',v['requiredRevision']==2 and v['installedRevision']==2 and v['installedMatchesRequired'] and v['roleActive'] and v['authenticatedMessages']==0)
            self.check('no publication or task delivery occurred during issuance-only tests',not any((p/'message-1.bin').exists()for p in roots))
        finally:os.umask(oldumask)
        return {'binary_sha256':S(self.bin.read_bytes()).hex(),'process_calls':self.calls,'checks':self.checks,'private_raw_or_hashes_logged':False,'synthetic_only':True,'whole_workspace_rollback_protected':False,'actual_remote_revocation_instantaneous':False,'authority_scope':'local signed latest-at-issuance and monotone authenticated public delivery, not global distributed atomicity','network':False}
def main():
    import argparse
    a=argparse.ArgumentParser();a.add_argument('binary');o=a.parse_args();v=Review(o.binary).main()
    (H/'ISSUER-ACTUAL.json').write_text(json.dumps(v,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'binary_sha256':v['binary_sha256'],'process_calls':v['process_calls'],'checks':len(v['checks'])},sort_keys=True))
if __name__=='__main__':main()
