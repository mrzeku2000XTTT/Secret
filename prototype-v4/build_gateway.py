#!/usr/bin/env python3
"""Build the four encrypted gateway executables from the exact offline assembly. Run before staging QA assets or creating compiler output."""
import argparse,hashlib,json,os,shutil,subprocess,sys
from pathlib import Path
H=lambda b:hashlib.sha256(b).hexdigest()
HERE=Path(__file__).resolve().parent
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--workspace',type=Path,required=True,help='Freshly assembled workspace returned by assemble_gateway.py')
a=parser.parse_args();w=a.workspace.resolve(strict=True)
if sys.flags.optimize:raise SystemExit("Do not use -O")
rows={n:h for h,n in (ln.split('  ',1)for ln in (HERE/'gateway-source.sha256').read_text().splitlines())}
actual={str(p.relative_to(w)):H(p.read_bytes()) for p in w.rglob('*')if p.is_file()and not p.is_symlink()}
if rows!=actual:raise SystemExit("Expected exact original assembly, no added files. Use a fresh new directory.")
B=shutil.which(os.environ.get('BLOOD_EXE','blood'))
if not B:raise SystemExit("Set BLOOD_EXE to reviewed native Blood 0.0.22.")
env=dict(os.environ,BLOOD_OFFLINE='1',BLOOD_NO_VERDICT_CACHE='1',BLOOD_TOOLCHAIN_AUTO='0')
pins=json.loads((w/'prototype-v4/native-gateway/receipts/encrypted-scope.json').read_bytes())['binarySHA256']
def run(*cmd):subprocess.run([B,*cmd],env=env,cwd=w/'aggregate-v4',check=True)
for pkg in ('http','mcp','control-v4'):run('check',pkg,'--all-errors')
for ent,name in [('secret.http.main','http'),('secret.mcp.main','mcp'),('secret.gateway_control.main','control'),('secret.seal_fixture.main','sealer')]:
    out=w/(name+'-native');run('build',ent,'--release','-o',str(out))
    if H(out.read_bytes())!=pins[name]:raise SystemExit("Different compiler/linker output for "+name+"; do not use pinned-run evidence for this binary.")
print(json.dumps({'checked_packages':3,'built_native':pins,'local_gateway_tests_ran':False},sort_keys=True))
