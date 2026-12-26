#!/usr/bin/env python3
"""Read-only actual release mode and caller-role substitution controls.
Private locator maps must refer solely to actual fresh synthetic QA roots.
No public contents or key-derived hashes emitted.
"""
import argparse,json
from pathlib import Path
from support import artifact,inventory,call,isolated
def main():
 p=argparse.ArgumentParser();p.add_argument('binary');p.add_argument('digest');p.add_argument('outer');p.add_argument('lab_map');p.add_argument('runtime_map');a=p.parse_args()
 isolated(a.outer);exe=artifact(a.binary,a.digest)
 roots={}
 for mode,path in [('lab',a.lab_map),('runtime',a.runtime_map)]:
  m=json.loads(Path(path).read_bytes());assert set(m)=={'admin','sender','recipient','worker'}
  for role,name in m.items():
   r=Path(name);assert r.parent==Path('/tmp') and r.name.startswith('secret-ivy003-qa-') and not r.is_symlink()
   roots[mode,role]=r
 before={k:inventory(v)for k,v in roots.items()}
 cases=[
  ('runtime-reject-injected-now',['--synthetic-endpoint-v3-runtime',roots['runtime','sender'],'status','-',1200]),
  ('runtime-root-reject-lab-mode',['--synthetic-endpoint-v3-lab',roots['runtime','sender'],'status','-',1200]),
  ('lab-root-reject-runtime-mode',['--synthetic-endpoint-v3-runtime',roots['lab','sender'],'status','-']),
  ('runtime-reject-crash-barrier',['--synthetic-endpoint-v3-runtime',roots['runtime','sender'],'send-hold',1]),
  ('runtime-reject-explicit-role-injection',['--synthetic-endpoint-v3-runtime',roots['runtime','worker'],'sender','status','-']),
  ('lab-reject-explicit-role-injection',['--synthetic-endpoint-v3-lab',roots['lab','worker'],'sender','status','-',1200]),
  ('runtime-admin-reject-injected-now',['--synthetic-endpoint-v3-admin-runtime',roots['runtime','admin'],'-','status',1200]),
  ('runtime-admin-root-reject-lab-mode',['--synthetic-endpoint-v3-admin-lab',roots['runtime','admin'],'-','status',1200]),
  ('lab-admin-root-reject-runtime-mode',['--synthetic-endpoint-v3-admin-runtime',roots['lab','admin'],'-','status']),
 ]
 results=[]
 for name,args in cases:
  r,ms=call(exe,args)
  assert r.returncode==2 and not r.stdout.strip(),name
  assert before=={k:inventory(v)for k,v in roots.items()},name+': filesystem changed'
  results.append({'case':name,'exit':2,'allEightPrivateRootsUnchanged':True})
 print(json.dumps({'nativeSha256':a.digest,'cases':results,'count':len(results),'externalNetwork':False,'productionAuthenticated':False,'currentAnchorConfirmed':False},sort_keys=True))
if __name__=='__main__':main()
