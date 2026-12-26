#!/usr/bin/env bash
set -euo pipefail
H="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE="${SECRET_V2_SOURCE:-$(cd "$H/.." && pwd)}"
PROVISION="${SECRET_V3_PROVISION:-$(cd "$H/../provision" && pwd)}"
S="$(mktemp -d "${TMPDIR:-/tmp}/secret-ivy003-registry.XXXXXX")"
trap 'rm -rf -- "$S"' EXIT
mkdir "$S"/{identity,crypto,clock,wire,provision,registry}
cp "$BASE"/identity/{identity,package}.blood "$S/identity/"
cp "$H/identity-v3-authority.blood.source" "$S/identity/identity-v3-authority.blood"
cp "$BASE"/crypto/{crypto,package}.blood "$BASE"/crypto/sodium_bridge.c "$S/crypto/"
cp "$BASE"/clock/{clock,package}.blood "$BASE"/clock/posix_clock.c "$S/clock/"
cp "$BASE"/envelope/wire/{wire,package}.blood "$S/wire/"
cp "$PROVISION"/{provision,package}.blood "$S/provision/"
cp "$H"/{registry,package,tests}.blood "$S/registry/"
printf 'Workspace{members:["identity","crypto","clock","wire","provision","registry"],toolchain:"0.0.22"}\n' > "$S/workspace.blood"
python3 - "$H/DEPENDENCY-SHA256.json" "$S" <<'PY'
import hashlib,json,sys
from pathlib import Path
for n,d in json.load(open(sys.argv[1])).items():
 assert hashlib.sha256((Path(sys.argv[2])/n).read_bytes()).hexdigest()==d,n
PY
export BLOOD_TOOLCHAIN_AUTO=0 BLOOD_OFFLINE=1 BLOOD_NO_VERDICT_CACHE=1
(cd "$S"; blood check; blood lint) > "$H/check-lint.log" 2>&1
(cd "$S"; blood test --engine vm -k "canonical independent freshness") > "$H/vm-pure.log" 2>&1
set +e
(cd "$S"; blood test --engine vm -k "random independent anchors") > "$H/vm-native-refusal.log" 2>&1
rc=$?
set -e
test "$rc" -eq 2
grep -q 'host effects require native execution' "$H/vm-native-refusal.log"
(cd "$S"; blood test --engine native --release --show-output --timeout 300) > "$H/native.log" 2>&1
python3 "$H/privacy.py" "$S"
python3 "$H/oracle.py" --check
cat "$H/check-lint.log" "$H/vm-pure.log" "$H/native.log"

