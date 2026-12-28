#!/usr/bin/env python3
"""Actual native negative controls on deliberately synthetic relay packets only."""
import hashlib,json,pathlib,shutil,subprocess,sys,tempfile,time,statistics
if len(sys.argv)!=2: raise SystemExit("usage: python3 negative-local.py /path/to/native-agent")
binary=pathlib.Path(sys.argv[1]).resolve()
def root():
    p=pathlib.Path(tempfile.mkdtemp(prefix='secret-ivy001-',dir='/tmp'));p.chmod(0o700);return p
def run(p,role,action,slot,now):
    return subprocess.run(['unshare','-Urn',str(binary),'--synthetic-local-v1',str(p),role,action,str(slot),str(now)],capture_output=True)
def good(*args):
    r=run(*args);assert r.returncode==0,(args[1:],r.stderr);return json.loads(r.stdout)
def snap(p): return {f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in p.iterdir() if f.is_file()}
def pair(p):
    good(p,'sender','init','-',1000);good(p,'recipient','init','-',1000);good(p,'worker','init','-',1000)
    good(p,'sender','send',1,1002)
p=root();pair(p);original=(p/'message-1.bin').read_bytes();checks=[]
def negative(name,mutate,role='recipient',slot=1,now=1003,action='receive'):
    q=root()
    try:
        for f in p.iterdir(): shutil.copyfile(f,q/f.name)
        f=q/'message-1.bin';data=mutate(original)
        if data is None:f.unlink()
        else:f.write_bytes(data)
        before=snap(q);r=run(q,role,action,slot,now)
        assert r.returncode==2 and not r.stdout and before==snap(q),(name,r.returncode,r.stdout,r.stderr)
        checks.append({'name':name,'exit':2,'noStateChange':True})
    finally:shutil.rmtree(q)
def flip(offset):
    def mutate(b):
        a=bytearray(b);a[offset]^=1;return bytes(a)
    return mutate
try:
    negative('missing relay',lambda _:None)
    negative('truncated packet',lambda b:b[:-1])
    negative('trailing bytes',lambda b:b+b'\x00')
    negative('malformed magic',flip(0))
    negative('unsupported version',flip(8))
    negative('wrong workspace header',flip(12))
    negative('unknown sender header',flip(60))
    negative('tampered nonce',flip(128))
    negative('tampered ciphertext',flip(152))
    negative('tampered signature',flip(-1))
    negative('wrong recipient invocation',lambda b:b,role='worker')
    negative('unavailable out-of-order slot',lambda b:b,slot=7)
    negative('expired valid packet',lambda b:b,now=1303)
    # No trusted wall clock exists for a fresh synthetic role. Cold clock rollback is tested separately.
    good(p,'recipient','receive',1,1003)
    before=snap(p);r=good(p,'recipient','receive',1,1004)
    assert r['duplicate'] and r['authenticatedMessages']==1 and before==snap(p)
    checks.append({'name':'exact duplicate receive idempotent','exit':0,'noStateChange':True})
    before=snap(p);r=good(p,'sender','send',1,1004)
    assert r['duplicate'] and r['authenticatedMessages']==1 and before==snap(p)
    checks.append({'name':'exact duplicate send idempotent','exit':0,'noStateChange':True})
finally:shutil.rmtree(p)
times=[]
for _ in range(3):
    p=root();start=time.perf_counter()
    try:
        for role in ('sender','recipient','worker'):good(p,role,'init','-',1000)
        for i,(s,r) in enumerate([('sender','recipient'),('recipient','sender'),('recipient','worker'),('worker','recipient'),('worker','recipient'),('recipient','worker'),('recipient','sender'),('sender','recipient')],1):
            good(p,s,'send',i,1000+2*i);good(p,r,'receive',i,1001+2*i)
        for role in ('sender','recipient','worker'):good(p,role,'status','-',1018)
        times.append(round((time.perf_counter()-start)*1000,3))
    finally:shutil.rmtree(p)
print(json.dumps({'scope':'controlled synthetic native local sequential; no network, production, or M3 load claim','binarySHA256':hashlib.sha256(binary.read_bytes()).hexdigest(),'passed':len(checks),'failed':0,'checks':checks,'benchmark':{'runs':3,'roles':3,'processCallsPerRun':22,'encryptedPacketsPerRun':8,'elapsedMs':times,'medianMs':statistics.median(times),'note':'Includes subprocess startup and separate network namespace creation per call; not a concurrent throughput or latency guarantee.'}},indent=2))
