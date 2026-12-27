#!/usr/bin/env python3
"""Independent aggregate-only synthetic transport tests. Never use real data."""
import argparse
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
import sys
import tempfile
import fcntl


def check(ok, label):
    if not ok:
        raise AssertionError(label)


def isolated(outer):
    check(os.readlink('/proc/self/ns/net') != outer, 'not isolated')
    check([r.split(':',1)[0].strip() for r in
           Path('/proc/net/dev').read_text().splitlines()[2:]] == ['lo'], 'unexpected interface')
    fd=os.open('/tmp',os.O_RDONLY|os.O_NOFOLLOW|os.O_DIRECTORY)
    try:
        mid=re.search(r'^mnt_id:\s*(\d+)$',Path(f'/proc/self/fdinfo/{fd}').read_text(),re.M)
        check(mid is not None,'missing mount id')
        mounted=[row for row in Path('/proc/self/mountinfo').read_text().splitlines()
                 if row.split()[0]==mid.group(1) and row.split()[4]=='/tmp']
    finally:os.close(fd)
    check(len(mounted)==1,'dedicated test /tmp mount required')
    fs=mounted[0].split(' - ',1)[1].split()[0]
    st=Path('/tmp').stat()
    check(fs=='tmpfs' or (fs=='ext4' and st.st_uid==os.geteuid() and
                         stat.S_IMODE(st.st_mode)==0o700),'private synthetic filesystem required')
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        q=struct.pack('16sh',b'lo',0)
        flags=struct.unpack('16sh',fcntl.ioctl(s.fileno(),0x8913,q)[:18])[1]
        if not flags&1:
            fcntl.ioctl(s.fileno(),0x8914,struct.pack('16sh',b'lo',flags|1))
    return fs


def exact(s,n):
    b=bytearray()
    while len(b)<n:
        more=s.recv(n-len(b))
        if not more:
            raise EOFError
        b.extend(more)
    return bytes(b)


def client_main():
    _,_,port,outer=sys.argv
    isolated(outer)
    wire=sys.stdin.buffer.read(32780)
    check(len(wire)>=12 and len(wire)<=32780, 'fixture wire bounds')
    try:
        with socket.create_connection(('127.0.0.1',int(port)),timeout=5) as sock:
            sock.settimeout(10)
            sock.sendall(wire)
            code,n=struct.unpack('<BI',exact(sock,5))
            check(n<=32768,'reply bound')
            data=exact(sock,n)
            print(json.dumps([code,data.hex()]))
    except (EOFError,ConnectionResetError,BrokenPipeError):
        # Lost response transport state: no claim of commit or delivery.
        raise SystemExit(3)


def sha(b):
    return hashlib.sha256(b).digest()


def inventory(root):
    result={}
    for p in [root,*sorted(root.iterdir())]:
        st=p.lstat()
        row=(st.st_mode,st.st_uid,st.st_gid,st.st_ino,st.st_nlink,st.st_size,st.st_mtime_ns)
        if stat.S_ISREG(st.st_mode):
            row+=('file',p.read_bytes())
        result[p.name if p!=root else '.']=row
    return result


def oracle(records):
    gen=len(records)+sum(acked for acked,_ in records.values())
    used=sum(len(b) for _,b in records.values())
    raw=struct.pack('<8sQHI',b'SDR2Q001',gen,len(records),used)
    for slot,(ack,b) in sorted(records.items()):
        raw+=struct.pack('<HBI',slot,ack,len(b))+b
    return raw+sha(raw)


def line(p,wait=8):
    with selectors.DefaultSelector() as sel:
        sel.register(p.stdout,selectors.EVENT_READ)
        check(sel.select(wait),'server marker timeout')
        return p.stdout.readline()


class Review:
    def __init__(self,exe,outer):
        self.exe=exe;self.outer=outer;self.checks=0;self.clients=0;self.starts=0;self.crashes=0
        self.p=None;self.port=0
        self.root=Path(tempfile.mkdtemp(prefix='secret-ivy003-relay-main-',dir='/tmp'))
        self.records={}
        self.other=Path(tempfile.mkdtemp(prefix='secret-ivy003-relay-other-',dir='/tmp'))
    def ck(self,yes,label):
        check(yes,label);self.checks+=1
    def control(self,mode,root,code):
        p=subprocess.run([str(self.exe),mode,str(root)],capture_output=True,timeout=8)
        self.ck(p.returncode==code and not p.stdout,'control exit or stdout changed')
    def start(self,mode='--synthetic-relay-serve'):
        self.ck(self.p is None,'already running')
        self.p=subprocess.Popen([str(self.exe),mode,str(self.root)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        m=re.fullmatch(rb'SECRET_DURABLE_RELAY 127\.0\.0\.1:(\d+)\n',line(self.p))
        self.ck(m is not None,'server did not start')
        self.port=int(m.group(1));self.starts+=1
    def stop(self,crash=False):
        self.ck(self.p is not None and self.p.poll() is None,'dead server')
        self.p.send_signal(signal.SIGKILL if crash else signal.SIGTERM)
        e=self.p.wait(timeout=8)
        self.ck(e==-(signal.SIGKILL if crash else signal.SIGTERM),'unexpected exit')
        self.p.stdout.close();self.p.stderr.close();self.p=None
        if crash:self.crashes+=1
    def spawn(self,op,slot,payload=b'',n=None,magic=b'SRL2',reserved=0):
        b=struct.pack('<4sBBHI',magic,op,reserved,slot,len(payload) if n is None else n)+payload
        p=subprocess.Popen([sys.executable,'-I','-B',str(Path(__file__).resolve()),'--client',str(self.port),self.outer],
                           stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        p.stdin.write(b);p.stdin.close();p.stdin=None
        self.clients+=1
        return p
    def req(self,op,slot,payload=b'',want=0,data=b'',**kw):
        p=self.spawn(op,slot,payload,**kw);out,err=p.communicate(timeout=15)
        self.ck(p.returncode==0,'client failed')
        self.ck(json.loads(out)==[want,data.hex()],'unexpected relay reply')
    def image(self):
        self.ck((self.root/'relay.queue').read_bytes()==oracle(self.records),'independent queue bytes diverged')
    def hold_and_kill(self,op,slot,payload):
        p=self.spawn(op,slot,payload)
        self.ck(line(self.p)==b'SECRET_DURABLE_RELAY_HELD\n','missing postcommit hold')
        self.ck(p.poll() is None,'acknowledged before crash barrier')
        self.image()
        self.stop(crash=True)
        out,err=p.communicate(timeout=15)
        self.ck(p.returncode==3 and not out,'lost reply was classified as successful')
    def run(self):
        self.control('--synthetic-relay-init',self.root,0);self.image()
        prev=inventory(self.root);self.control('--synthetic-relay-init',self.root,2)
        self.ck(prev==inventory(self.root),'duplicate init changed files')
        self.start()
        prev=inventory(self.root);self.control('--synthetic-relay-serve',self.root,2)
        self.ck(prev==inventory(self.root),'second writer changed files')
        a=sha(b'synthetic opaque 1')+sha(b'synthetic opaque 2')
        b=sha(b'synthetic opaque 3')
        c=sha(b'synthetic opaque max')*1024
        self.req(1,1,a);self.records[1]=(False,a);self.image()
        frozen=inventory(self.root)
        self.req(1,1,a,want=1);self.req(1,1,b,want=2)
        self.req(2,1,data=a);self.req(2,1,data=a)
        self.req(3,1,sha(b),want=2);self.req(2,88,want=3)
        self.req(3,88,sha(a),want=3)
        self.req(1,0,a,want=4);self.req(1,1025,a,want=4)
        self.req(1,1,want=4);self.req(3,1,b'bad',want=4)
        self.req(9,1,want=4);self.req(2,1,want=4,magic=b'SRL1')
        self.req(2,1,want=4,reserved=1);self.req(1,2,want=4,n=32769)
        self.ck(frozen==inventory(self.root),'negative/idempotent/read changed disk')
        self.req(1,1024,c);self.records[1024]=(False,c);self.req(2,1024,data=c);self.image()
        self.stop()
        self.start('--synthetic-relay-hold-put')
        self.records[2]=(False,b)
        self.hold_and_kill(1,2,b)
        self.start()
        frozen=inventory(self.root)
        self.req(1,2,b,want=1);self.req(2,2,data=b);self.req(1,2,a,want=2)
        self.ck(frozen==inventory(self.root),'restart retry changed committed put')
        self.req(3,1,sha(a));self.records[1]=(True,a);self.image()
        frozen=inventory(self.root)
        self.req(2,1,want=6);self.req(1,1,a,want=6);self.req(3,1,sha(a),want=6)
        self.req(3,1,sha(b),want=2);self.req(1,1,b,want=2)
        self.ck(frozen==inventory(self.root),'terminal retry changed disk')
        self.stop()
        self.start('--synthetic-relay-hold-ack')
        self.records[2]=(True,b)
        self.hold_and_kill(3,2,sha(b))
        self.start()
        frozen=inventory(self.root)
        self.req(3,2,sha(b),want=6);self.req(1,2,b,want=6);self.req(2,2,want=6)
        self.req(3,2,sha(a),want=2);self.req(2,1024,data=c)
        self.ck(frozen==inventory(self.root),'restart retry changed committed ack')
        self.image();self.stop()

        # The bridge permits explicit discard of an uncommitted temp only
        # after the committed Blood queue is checked. Never adopt staged bytes.
        pending=self.root/'.secret.pending'
        pending.write_bytes(b'not a committed generation');pending.chmod(0o600)
        frozen=inventory(self.root);self.control('--synthetic-relay-serve',self.root,2)
        self.ck(frozen==inventory(self.root),'pending startup changed state')
        queue_before=frozen['relay.queue']
        self.control('--synthetic-relay-recover',self.root,0)
        after=inventory(self.root)
        self.ck('.secret.pending' not in after and after['relay.queue']==queue_before,'recovery changed committed image')
        self.control('--synthetic-relay-recover',self.root,0)
        self.start();self.req(2,1024,data=c);self.req(2,2,want=6);self.stop();self.image()

        # Deliberately corrupt a disposable distinct synthetic root.
        self.control('--synthetic-relay-init',self.other,0)
        f=self.other/'relay.queue';f.write_bytes(f.read_bytes()[:-1]+b'\0')
        pend=self.other/'.secret.pending';pend.write_bytes(b'synthetic staged');pend.chmod(0o600)
        frozen=inventory(self.other)
        self.control('--synthetic-relay-recover',self.other,2)
        self.control('--synthetic-relay-serve',self.other,2)
        self.ck(frozen==inventory(self.other),'corruption refusal changed files')
        link=self.root.parent/('secret-ivy003-relay-link-'+self.other.name[-8:])
        link.symlink_to(self.other,target_is_directory=True)
        self.control('--synthetic-relay-serve',link,2)
        self.ck(frozen==inventory(self.other),'symlink refusal changed target')
        return {'actualNativeServerLaunches':self.starts,'actualSeparateClientProcesses':self.clients,
                'assertions':self.checks,'actualSigkillAfterDurableCommitBeforeReply':self.crashes,
                'finalGeneration':len(self.records)+sum(a for a,_ in self.records.values()),
                'finalSlots':len(self.records),'acknowledgedSlots':sum(a for a,_ in self.records.values()),
                'finalPendingSlots':sum(not a for a,_ in self.records.values()),
                'exactIndependentOpaqueImage':True,'exclusiveWriterRefusal':True,
                'noMutationOnRetryAndRefusal':True,'temporaryCandidateNeverAdopted':True,
                'externalNetwork':False,'taskExecutionAuthority':False,'authenticatedSender':False,
                'walletOrRealProvider':False,'realCiphertextUsed':False}
    def close(self):
        if self.p and self.p.poll() is None:
            self.p.kill();self.p.wait(timeout=5)


def main():
    a=argparse.ArgumentParser();a.add_argument('binary',type=Path);a.add_argument('sha256');a.add_argument('outer');x=a.parse_args()
    fs=isolated(x.outer);os.umask(0o077)
    exe=x.binary.resolve(strict=True)
    check(sha(exe.read_bytes()).hex()==x.sha256,'native binary pin')
    r=Review(exe,x.outer)
    try: result=r.run()
    finally:r.close()
    result['nativeBinarySha256']=x.sha256
    result['testFilesystem']=fs
    print(json.dumps(result,sort_keys=True))


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--client':client_main()
    else:main()

