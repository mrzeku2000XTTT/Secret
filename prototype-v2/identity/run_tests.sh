#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export BLOOD_OFFLINE=1 BLOOD_TOOLCHAIN_AUTO=0 BLOOD_NO_VERDICT_CACHE=1
python3 - <<'PY'
import json,hashlib,shutil
from pathlib import Path
H=Path('.');S=H/'test-stage';S.mkdir(exist_ok=True)
deps=json.loads((H/'DEPENDENCY-SHA256.json').read_text())['dependencies']
for dst,val in deps.items():
 p=H/val['path'];data=p.read_bytes();assert hashlib.sha256(data).hexdigest()==val['sha256'],p
 target=S/dst;target.parent.mkdir(exist_ok=True,parents=True);target.write_bytes(data)
d=S/'identity';d.mkdir(exist_ok=True)
for f in ('package.blood','identity.blood','tests.blood'):shutil.copyfile(H/f,d/f)
(S/'workspace.blood').write_text('Workspace{members:["wire","crypto","clock","identity"],toolchain:"0.0.22"}\n')
PY
# Public synthetic independent canonical oracle.
python3 oracle.py
(
cd test-stage
blood check 2>&1 | tee ../check.log
blood test --engine native --show-output 2>&1 | tee ../native-tests.log
blood lint 2>&1 | tee ../lint.log
set +e; blood test --engine vm > ../vm-tests.log 2>&1; code=$?; set -e
echo "VM exit: $code" >> ../vm-tests.log
test "$code" -eq 2
grep -q 'refused=6' ../vm-tests.log
)
python3 privacy.py
