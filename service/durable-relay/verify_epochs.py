#!/usr/bin/env python3
"""Synthetic-only epoch-retention planning review; never opens real Secret data."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import socket
import stat
import struct
import subprocess
import tempfile


def digest(b):return hashlib.sha256(b).digest()


def exact(s,n):
    out=bytearray()
    while len(out)<n:
        x=s.recv(n-len(out))
        assert x
        out.extend(x)
    return bytes(out)


def isolated(outer):
    assert os.readlink('/proc/self/ns/net')!=outer
    assert [r.split(':',1)[0].strip() for r in
            Path('/proc/net/dev').read_text().splitlines()[2:]]==['lo']
    fd=os.open('/tmp',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        mid=re.search(r'^mnt_id:\s*(\d+)$',Path(f'/proc/self/fdinfo/{fd}').read_text(),re.M)
        assert mid
        mounts=[r for r in Path('/proc/self/mountinfo').read_text().splitlines()
                if r.split()[0]==mid.group(1) and r.split()[4]=='/tmp']
    finally:os.close(fd)
    assert len(mounts)==1
    fs=mounts[0].split(' - ',1)[1].split()[0]
    st=Path('/tmp').stat()
    assert fs=='tmpfs' or (fs=='ext4' and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        flags=struct.unpack('16sh',fcntl.ioctl(s.fileno(),0x8913,struct.pack('16sh',b'lo',0))[:18])[1]
        if not flags&1:fcntl.ioctl(s.fileno(),0x8914,struct.pack('16sh',b'lo',flags|1))
    return fs


def inventory(root):
    result={}
    for p in [root,*sorted(root.iterdir())]:
        z=p.lstat()
        fields=(z.st_dev,z.st_ino,z.st_mode,z.st_uid,z.st_gid,z.st_size,z.st_nlink,z.st_mtime_ns)
        if stat.S_ISREG(z.st_mode):fields+=(p.read_bytes(),)
        result[p.name if p!=root else '.']=fields
    return result


def opaque_image(records):
    raw=struct.pack('<8sQHI',b'SDR2Q001',len(records)+sum(a for a,_ in records.values()),
                    len(records),sum(len(b) for a,b in records.values()))
    for slot,(a,b) in sorted(records.items()):raw+=struct.pack('<HBI',slot,a,len(b))+b
    return raw+digest(raw)


def catalog_oracle(scope,images):
    raw=struct.pack('<8s32sH',b'SDEPOCH1',scope,len(images))
    for im in images:
        magic,g,n,size=struct.unpack('<8sQHI',im[:22])
        assert magic==b'SDR2Q001' and g==2*n and im[-32:]==digest(im[:-32])
        raw+=struct.pack('<32sQHI',digest(im),g,n,size)
    return raw+digest(raw)


class Review:
    def __init__(self,relay,planner):
        self.relay=relay;self.planner=planner
        self.scope=digest(b'Secret synthetic epoch planning scope A')
        self.other=digest(b'Secret synthetic epoch planning scope B')
        self.q1=self.new('relay');self.q2=self.new('relay')
        self.p=self.new('epoch')
        self.bad=self.new('epoch')
        self.zero=self.new('epoch')
        self.calls=0;self.launches=0;self.requests=0;self.checks=0;self.refused=0
    @staticmethod
    def new(kind):return Path(tempfile.mkdtemp(prefix=f'secret-ivy003-{kind}-epochqa-',dir='/tmp'))
    def ck(self,x,name):
        assert x,name
        self.checks+=1
    def planner_call(self,mode,root,scope,expected=0,epoch=None,queue=None,image=None):
        args=[str(self.planner),mode,str(root),scope.hex()]
        if epoch is not None:args.extend([str(epoch),str(queue),image.hex()])
        p=subprocess.run(args,capture_output=True,timeout=10)
        self.calls+=1
        self.ck(p.returncode==expected,'planner exit')
        self.ck(p.stdout==(b'SECRET_EPOCH_PLAN_ONLY\n' if expected==0 and epoch is not None else b''),'planner output')
        if expected==2:self.refused+=1
    def init_relay(self,root):
        p=subprocess.run([str(self.relay),'--synthetic-relay-init',str(root)],capture_output=True,timeout=10)
        self.ck(p.returncode==0 and not p.stdout,'legacy init')
        self.ck((root/'relay.queue').read_bytes()==opaque_image({}),'legacy init image')
    @contextmanager
    def running(self,root):
        p=subprocess.Popen([str(self.relay),'--synthetic-relay-serve',str(root)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(p.stdout,selectors.EVENT_READ)
                self.ck(sel.select(8),'legacy startup timeout')
            m=re.fullmatch(rb'SECRET_DURABLE_RELAY 127\.0\.0\.1:(\d+)\n',p.stdout.readline())
            self.ck(m is not None,'legacy startup')
            self.launches+=1
            yield int(m.group(1))
        finally:
            if p.poll() is None:p.send_signal(signal.SIGTERM);p.wait(timeout=8)
            p.stdout.close();p.stderr.close()
    def request(self,port,op,slot,data=b'',code=0,want=b''):
        with socket.create_connection(('127.0.0.1',port),timeout=4) as s:
            s.sendall(struct.pack('<4sBBHI',b'SRL2',op,0,slot,len(data))+data)
            k,n=struct.unpack('<BI',exact(s,5));self.ck(n<=32768,'wire length')
            self.ck(k==code and exact(s,n)==want,'legacy reply')
        self.requests+=1
    def propose(self,epoch,root,im,expected=0,scope=None):
        self.planner_call('--synthetic-epoch-propose',self.p,scope or self.scope,expected,epoch,root,im)
    def review(self,epoch,root,im,expected=0,scope=None):
        self.planner_call('--synthetic-epoch-review',self.p,scope or self.scope,expected,epoch,root,im)
    def catalog(self,images):
        self.ck((self.p/'relay.epochs').read_bytes()==catalog_oracle(self.scope,images),'independent plan bytes')
    def run(self):
        a=digest(b'opaque synthetic payload A');b=digest(b'opaque synthetic payload B')
        self.planner_call('--synthetic-epoch-init',self.p,self.scope);self.catalog([])
        snap=inventory(self.p)
        self.planner_call('--synthetic-epoch-init',self.p,self.scope,2)
        self.ck(snap==inventory(self.p),'duplicate init mutated state')
        zero=inventory(self.zero)
        self.planner_call('--synthetic-epoch-init',self.zero,bytes(32),2)
        self.ck(zero==inventory(self.zero),'invalid scope init mutated state')
        self.init_relay(self.q1);self.init_relay(self.q2)
        self.propose(1,self.q1,digest(opaque_image({})),2)
        with self.running(self.q1) as port:
            self.request(port,1,1,a)
            im=opaque_image({1:(False,a)})
            q=inventory(self.q1)
            self.propose(1,self.q1,digest(im),2) # exclusive observation refused
            self.ck(q==inventory(self.q1),'busy observation mutated queue')
        pending=inventory(self.q1)
        self.propose(1,self.q1,digest(im),2) # unlocked, but unacknowledged
        self.ck(pending==inventory(self.q1) and snap==inventory(self.p),'pending proposal mutated state')
        with self.running(self.q1) as port:
            self.request(port,2,1,want=a);self.request(port,3,1,digest(a))
        im1=opaque_image({1:(True,a)})
        d1=digest(im1)
        self.ck((self.q1/'relay.queue').read_bytes()==im1,'closed legacy image')
        old1=inventory(self.q1)
        self.propose(1,self.q1,digest(b'wrong'),2);self.propose(2,self.q1,d1,2)
        self.propose(1,self.q1,d1,2,self.other)
        self.review(1,self.q1,d1,2)
        self.ck(snap==inventory(self.p) and old1==inventory(self.q1),'bad proposals changed state')
        self.propose(1,self.q1,d1);self.catalog([im1])
        self.ck(old1==inventory(self.q1),'proposal modified source queue')
        snapshot=inventory(self.p)
        self.review(2,self.q1,d1);self.review(1,self.q1,d1,2)
        self.review(3,self.q1,d1,2);self.review(2,self.q1,d1,2,self.other)
        self.propose(1,self.q1,d1,2);self.propose(2,self.q1,d1,2)
        self.ck(snapshot==inventory(self.p) and old1==inventory(self.q1),'review/refusal modified state')
        with self.running(self.q1) as port:
            self.request(port,2,1,code=6);self.request(port,1,1,a,code=6)
            self.request(port,1,2,b)
        # The actual SRL2 listener is deliberately unchanged, and a changed
        # queue invalidates review of the earlier proposal. No live switch.
        im_changed=opaque_image({1:(True,a),2:(False,b)})
        self.ck((self.q1/'relay.queue').read_bytes()==im_changed,'legacy compatibility after plan')
        changed=inventory(self.q1)
        self.review(2,self.q1,d1,2);self.review(2,self.q1,digest(im_changed),2)
        self.ck(snapshot==inventory(self.p) and changed==inventory(self.q1),'changed observation altered records')

        with self.running(self.q2) as port:
            self.request(port,1,7,b);self.request(port,3,7,digest(b))
        im2=opaque_image({7:(True,b)});d2=digest(im2)
        self.ck((self.q2/'relay.queue').read_bytes()==im2,'second closed image')
        old2=inventory(self.q2)
        self.propose(2,self.q2,d2);self.catalog([im1,im2])
        final=inventory(self.p)
        self.review(3,self.q2,d2);self.review(2,self.q2,d2,2)
        self.review(4,self.q2,d2,2);self.review(3,self.q1,d1,2)
        self.propose(3,self.q2,d2,2)
        self.ck(final==inventory(self.p) and old2==inventory(self.q2) and changed==inventory(self.q1),'retired records mutated')
        self.planner_call('--synthetic-epoch-init',self.bad,self.scope)
        f=self.bad/'relay.epochs';r=f.read_bytes();f.write_bytes(r[:-1]+bytes([r[-1]^1]))
        tmp=self.bad/'.secret.pending';tmp.write_bytes(b'synthetic incomplete plan');tmp.chmod(0o600)
        old_bad=inventory(self.bad)
        self.planner_call('--synthetic-epoch-review',self.bad,self.scope,2,3,self.q2,d2)
        self.planner_call('--synthetic-epoch-propose',self.bad,self.scope,2,1,self.q2,d2)
        self.ck(old_bad==inventory(self.bad) and old2==inventory(self.q2),'corrupt planner refusal mutated records')
        self.catalog([im1,im2])
        return {'actualNativePlannerSubprocesses':self.calls,'actualNativeLegacyRelayLaunches':self.launches,
                'actualLoopbackRequests':self.requests,'assertions':self.checks,'plannerRefusals':self.refused,
                'persistedSyntheticRetirementWitnesses':2,'candidateNextEpoch':3,
                'staleWrongScopeFutureRefused':True,'originalRelayUnchanged':True,
                'changedQueueInvalidatedReview':True,'noSourceMutationByPlanner':True,
                'noQueueDeletion':True,'noTaskAuthority':True,'noActualEpochSwitch':True,
                'externalNetwork':False,'realProviders':False,'walletUsed':False}


def main():
    p=argparse.ArgumentParser()
    p.add_argument('relay',type=Path);p.add_argument('relay_sha')
    p.add_argument('planner',type=Path);p.add_argument('planner_sha');p.add_argument('outer')
    x=p.parse_args();fs=isolated(x.outer);os.umask(0o077)
    relay=x.relay.resolve(strict=True);planner=x.planner.resolve(strict=True)
    assert digest(relay.read_bytes()).hex()==x.relay_sha
    assert digest(planner.read_bytes()).hex()==x.planner_sha
    r=Review(relay,planner).run()
    r['legacyRelaySha256']=x.relay_sha;r['plannerSha256']=x.planner_sha;r['testFilesystem']=fs
    print(json.dumps(r,sort_keys=True))


if __name__=='__main__':main()

