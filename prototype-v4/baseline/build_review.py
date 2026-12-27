#!/usr/bin/env python3
"""Portable offline reviewer rebuild. Writes to an explicitly chosen fresh review workspace, never the frozen source or real roots."""
import argparse,hashlib,json,os,shlex,shutil,subprocess,sys
from pathlib import Path
sys.dont_write_bytecode=True
H=lambda b:hashlib.sha256(b).hexdigest()
HERE=Path(__file__).resolve().parent
pins=json.loads((HERE/'references/PINS.json').read_text())
p=argparse.ArgumentParser();p.add_argument('--dest',required=True,type=Path);p.add_argument('--assets',type=Path,help='directory of original checked-out static UI files; never bundled');p.add_argument('--verify-only',action='store_true');a=p.parse_args()
subprocess.run([sys.executable,str(HERE/'verify_source.py')],check=True)
if a.verify_only:sys.exit(0)
dest=a.dest.resolve();assert not dest.exists() and dest!=HERE and HERE not in dest.parents,'choose a new, separate writable directory'
dest.mkdir(parents=True);A=dest/'aggregate-v4';P=dest/'prototype-v4'
shutil.copytree(HERE/'aggregate-v4',A);shutil.copytree(HERE/'prototype-v4',P)
shutil.copytree(HERE/'references',dest/'references')
if a.assets:
 ui=a.assets.resolve(strict=True)
 for n,sha in pins['runtime_assets'].items():
  q=Path(n).relative_to('ui');f=ui/q;assert f.is_file()and not f.is_symlink(),q
  b=f.read_bytes();assert H(b)==sha,q
  out=A/n;out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(b)
B=os.environ.get('BLOOD_EXE','blood');env=dict(os.environ,BLOOD_OFFLINE='1',BLOOD_TOOLCHAIN_AUTO='0',BLOOD_NO_VERDICT_CACHE='1')
def call(cwd,argv):
 print('> blood '+' '.join(shlex.quote(v)for v in argv),flush=True)
 subprocess.run([B,*argv],cwd=cwd,env=env,check=True)
# V3 fixture: retain reviewed endpoint-v3 source, its normal single-slot ABI,
# and only the pinned synthetic prefix change. Exclude V4-only endpoint/durable
# accessors and floor bridge. Fixture executes solely to enroll synthetic roots.
F=dest/'fixture-build';shutil.copytree(A,F,ignore=shutil.ignore_patterns('ui'))
raw=(HERE/'references/v3-posix_bridge.c').read_bytes();assert H(raw)==pins['prior_fixture_v3_posix_sha256']
adapted=raw.replace(b'/tmp/secret-ivy003-',b'/tmp/secret-ivy004-');assert H(adapted)==pins['scoped_fixture_v3_posix_sha256']
(F/'durable/posix_bridge.c').write_bytes(adapted)
for n in ('endpoint-v3/gateway_local.blood','durable/open_endpoint_read.blood','registry-v3/registry-floor.blood'):
 (F/n).unlink()
# Blood resolves every workspace member before compiling even a selected
# entry. V4 dependents must not remain visible to the V3 fixture resolver
# after removing the additive V4 accessors.
fixture_members=('clock','crypto','durable','endpoint-v3','identity','provision','receipts','registry-v3','state','wire')
(F/'workspace.blood').write_text('Workspace {members:['+', '.join(json.dumps(n)for n in fixture_members)+'],toolchain:"0.0.22"}\n')
call(F,['build','secret.endpoint_v3.main','--release','-o','endpoint-v4-fixture-native'])
shutil.copy2(F/'endpoint-v4-fixture-native',A/'endpoint-v4-fixture-native')
for package,entry,name in [('control-v4','secret.gateway_control.main','gateway-control-final'),('http','secret.http.main','gateway-http-final'),('mcp','secret.mcp.main','gateway-mcp-final')]:
 call(A,['check',package,'--all-errors']);call(A,['build',entry,'--release','-o',name])
out={name:H((A/name).read_bytes())for name in pins['recorded_executable_sha256']}
exact=out==pins['recorded_executable_sha256']
print(json.dumps({'reviewer_native_binaries':out,'recorded_binary_identity_match':exact,'native_checks_ran':True,'transport_qa_ran':False,'ui_assets_supplied':bool(a.assets)},indent=2))
if not exact:
 raise SystemExit('Rebuild differs from previously recorded executable pins. Do not present this as the pinned run; use separately reviewed toolchain and source/QA rerun with fresh receipt.')
