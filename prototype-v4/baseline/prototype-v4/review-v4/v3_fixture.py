#!/usr/bin/env python3
"""Actual prior-native V3 provisioning/identity fixture for isolated V4 QA.
No production source, no external provider, no saved private fixture bytes.
Only owned fresh direct /tmp roots; private values never leave this process.
"""
import os,sys,tempfile,subprocess,time,shutil,stat
from pathlib import Path
from authority_oracle import *
from local_clients import checked_exe,isolate,json_load,inventory
from cryptography.hazmat.primitives.serialization import PrivateFormat,NoEncryption
HERE=Path(__file__).resolve().parent
V3=HERE.parents[2]/'secret-ivy003'
V3_NATIVE=V3/'endpoint-stage.pgIejz/endpoint-native-rotation'
V3_NATIVE_PIN='56df5986eacda91430d1b2c8d1f7cfcf9e0aa3a1282af640fab54bde222b5279'
for p,pin in [('review-v3/provision_oracle.py','7317f060ef42b89433654b025c44f8e2ba386bc9c303672d105c8d47e3280246'),
 ('review-v3/support.py','31aadeef4937b333212f5fe0246ac140f76b04ce330f36fb54fa67d8e74d9e44'),
 ('review/reference_kat.py','eee90c923abe2eb65e6550fc10fb64176c180d6bd321efefde79f80909e67d8d'),
 ('review/wire_oracle.py','07a1c2409eaaea4d4b5240cdc87734794fc64b04c2b9c59495a8881831405515')]:
 assert H((V3/'prototype-v3'/p).read_bytes()).hex()==pin
sys.path.insert(0,str(V3/'prototype-v3/review-v3'))
from provision_oracle import endpoint_state,admin,history,partition,scope_vs_registry
sys.path.pop(0)
ROLES=('sender','recipient','worker')
def bounded_read(p,limit=8*1024*1024):
 st=p.lstat();assert stat.S_ISREG(st.st_mode)and st.st_nlink==1 and st.st_size<=limit
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 with os.fdopen(fd,'rb') as f:
  now=os.fstat(f.fileno());assert (now.st_ino,now.st_dev)==(st.st_ino,st.st_dev)
  r=f.read(limit+1);assert len(r)==st.st_size
 return r
def admin_state(p):
 raw=bounded_read(p/'admin.state',225000)
 assert raw[:8]==b'SECADS03'and H(raw[:-32])==raw[-32:] and raw[8]in(1,2)
 assert int.from_bytes(raw[9:11],'little')==120
 a=admin(raw[11:131]);gen=raw[131:163];n=int.from_bytes(raw[163:167],'little')
 assert 0<n<=222000 and 167+n+1<=len(raw)-32
 hist=raw[167:167+n];z=raw[167+n];assert 168+n+z==len(raw)-32
 a.update(genesis=gen,history=history(hist,a['public'],a['workspace'],gen),history_wire=hist)
 an=bounded_read(p/'admin.anchor',120);assert an==b'SECADA03'+a['workspace']+a['public']+gen+H(b'SECADA03'+a['workspace']+a['public']+gen)
 return a
class Fixture:
 def __init__(self,outer,*,mode='lab',now=1000,v3_path=V3_NATIVE,v3_pin=V3_NATIVE_PIN):
  isolate(outer);assert mode in('lab','runtime')and now>0
  self.mode=mode;self.now=now;self.outer=outer;self.bin=checked_exe(v3_path,v3_pin);self.calls=0;self.logs=[];self.owned=[]
  self.roles={r:self._root(r)for r in ROLES};self.admin_root=self._root('admin')
  self.call(['--synthetic-endpoint-v3-provision-'+mode,self.admin_root,*[self.roles[r] for r in ROLES],*self.timearg()])
  self.refresh()
  assert partition(list(self.prov.values()),self.a['public'],self.a['genesis'])['crossEndpointKeyIsolation']
  assert scope_vs_registry(list(self.prov.values()),self.a['history'])
  assert len(self.a['history'])==1 and len(set(self.caller_keys()))==3
 def _root(self,role):
  # V3 POSIX ABI requires direct leaves (not nested), each fresh private mode0700.
  p=Path(tempfile.mkdtemp(prefix='secret-ivy003-v4qa-'+role+'-',dir='/tmp'))
  assert p.parent==Path('/tmp') and not p.is_symlink() and stat.S_IMODE(p.stat().st_mode)==0o700;self.owned.append(p);return p
 def timearg(self):return [str(self.now)]if self.mode=='lab'else[]
 def tick(self):return self.now if self.mode=='lab'else int(time.time())
 def call(self,args,*,ok=True):
  self.calls+=1
  p=subprocess.run([self.bin,*map(str,args)],capture_output=True,timeout=20,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
  assert len(p.stdout)+len(p.stderr)<=131072
  self.logs.extend([p.stdout,p.stderr])
  if ok:
   assert p.returncode==0,'actual prior native V3 fixture command refused';r=json_load(p.stdout);assert r.get('ok')is True
   for f in('anchorConfirmed','networkContacted','walletUsed','productionAuthenticated','apiDeployed','fullWorkspaceRollbackProtected','synced'):
    if f in r:assert r[f]is False
   return r
  assert p.returncode==2 and not p.stdout;return None
 def refresh(self):
  self.a=admin_state(self.admin_root)
  self.ep={r:endpoint_state(bounded_read(p/'endpoint.state'))for r,p in self.roles.items()}
  self.prov={r:s['provision']for r,s in self.ep.items()}
  for r,p in self.prov.items():
   assert p['admin']==self.a['public'] and p['workspace']==self.a['workspace'] and p['genesis']==self.a['genesis']
   an=bounded_read(self.roles[r]/'endpoint.anchor',136);body=b'SECANC03'+p['workspace']+p['admin']+p['genesis']+p['member']
   assert an==body+H(body)
 def caller_keys(self):
  # Generate once, never save, one distinct delegated caller per actor and extra caller separately.
  if not hasattr(self,'callers'):self.callers={r:Ed25519PrivateKey.generate()for r in ROLES}
  return [public(k)for k in self.callers.values()]
 def member(self,role):return self.prov[role]['member']
 def endpoint(self,role,action,slot='-',*,ok=True):
  return self.call(['--synthetic-endpoint-v3-'+self.mode,self.roles[role],action,slot,*self.timearg()],ok=ok)
 def admin_issue(self,role):
  return self.call(['--synthetic-endpoint-v3-admin-'+self.mode,self.admin_root,self.roles[role],'issue',*self.timearg()])
 def learn(self,role,*,install):
  # V3 known signed floor acquired through actual original endpoint challenge.
  self.endpoint(role,'challenge-send','1');self.admin_issue(role);self.endpoint(role,'expect')
  if install:self.endpoint(role,'install')
  self.refresh();return self.ep[role]['requiredRevision']
 def install(self,role):
  self.endpoint(role,'install');self.refresh();return self.ep[role]['installedRevision']
 def revoke(self,role):
  self.call(['--synthetic-endpoint-v3-admin-'+self.mode,self.admin_root,role,'revoke',*self.timearg()]);self.refresh();return len(self.a['history'])
 def rotate(self,role):
  self.call(['--synthetic-endpoint-v3-rotate-'+self.mode,self.admin_root,*[self.roles[r]for r in ROLES],role,*self.timearg()]);self.refresh();return len(self.a['history'])
 def grant(self,role,*,callers=None,**override):
  p=self.prov[role];latest=self.a['history'][-1];k=(callers or self.callers)[role]
  n=self.tick();kw=dict(workspace=p['workspace'],member=p['member'],member_pk=p['public'][-1],generation=len(p['public']),genesis=p['genesis'],registry_pin=latest['pin'],revision=latest['revision'],caller_pk=public(k),grant_id=os.urandom(16),permissions=31,audiences=3,event_mask=126,offer_scope=7,wide=True,issued=n,expiry=n+600)
  kw.update(override);return sign_body(Ed25519PrivateKey.from_private_bytes(self.a['seed']),GRANT,grant_body(**kw))
 def freshness(self,role,challenge,*,revision=None):
  p=self.prov[role];row=self.a['history'][-1]if revision is None else self.a['history'][revision-1];n=self.tick()
  return sign_body(Ed25519PrivateKey.from_private_bytes(self.a['seed']),FRESH,freshness_body(workspace=p['workspace'],member=p['member'],genesis=p['genesis'],revision=row['revision'],pin=row['pin'],challenge=challenge,issued=n,expiry=n+45))
 def sign(self,role,g,request_id,b,challenge):
  n=self.tick();return sign_body(self.callers[role],REQUEST,request_body(g,request_id,b,challenge,n,n+30))
 def private_markers(self):
  # Only memory; scans must NEVER report raw secret values or private hashes.
  values=[self.a['seed'],*[k.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption())for k in self.callers.values()]]
  for p in self.prov.values():values.extend([p['seed'],*[z[0]for z in p['pairs'].values()]])
  return list(set(values))
 def snapshot(self):return {r:inventory(p)for r,p in [('admin',self.admin_root),*self.roles.items()]}
 def close(self):
  # Only private fresh roots recorded on successful mkdir, no recursive path derived from an untrusted string.
  for p in reversed(self.owned):
   if p.exists():assert p.parent==Path('/tmp')and p.name.startswith('secret-ivy003-v4qa-')and p.is_dir()and not p.is_symlink();shutil.rmtree(p)
  self.owned=[];self.ep={};self.prov={};self.a={};self.callers={};self.logs=[]
