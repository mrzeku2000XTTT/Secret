#!/usr/bin/env bash
set -euo pipefail
if [[ $# != 2 || ($2 != lab && $2 != runtime) ]]; then echo "Usage: bash qa-v2/run-positive.sh /absolute/path/to/native-agent lab|runtime" >&2; exit 2; fi
BIN=$(realpath "$1"); MODE=$2; [[ -x "$BIN" ]]
W=$(mktemp -d /tmp/secret-ivy002-XXXXXXXX); chmod 700 "$W"; umask 077; export BIN MODE W
unshare -Urn -- bash -eu -c '
run(){ local role=$1 act=$2 arg=$3 now=$4; if [[ $MODE == lab ]]; then "$BIN" --synthetic-local-v2-lab "$W" "$role" "$act" "$arg" "$now"; else "$BIN" --synthetic-local-v2-runtime "$W" "$role" "$act" "$arg"; fi; }
run admin trust-init - 1000
for r in sender recipient worker; do run "$r" init - 1000; done
i=1
for pair in "sender recipient" "recipient sender" "recipient worker" "worker recipient" "worker recipient" "recipient worker" "recipient sender" "sender recipient"; do
 set -- $pair; run "$1" send "$i" "$((1000+2*i))"; run "$2" receive "$i" "$((1001+2*i))"; i=$((i+1))
done
for r in sender recipient worker; do run "$r" status - 1018; done
' > "$W/process.log"
python3 - "$W" "$MODE" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]);mode=sys.argv[2];r=[json.loads(l) for l in (p/'process.log').read_text().splitlines()]
assert len(r)==23 and all(x['ok'] and not any(x[k] for k in ['networkContacted','walletUsed','anchorConfirmed','productionAuthenticated','apiDeployed','fullWorkspaceRollbackProtected']) for x in r)
assert all(x['mode']=='synthetic-local-v2-'+mode for x in r)
s={x['role']:x for x in r if x['action']=='status'};assert [s[k]['authenticatedMessages'] for k in ['sender','recipient','worker']]==[4,8,4]
assert s['sender']['parentStatus']==s['recipient']['parentStatus']=='Receipted' and s['recipient']['childStatus']==s['worker']['childStatus']=='Receipted'
assert len(list(p.glob('message-*.bin')))==8 and len(list(p.glob('*.ledger')))==4
print(json.dumps({'mode':mode,'processCalls':23,'encryptedMessages':8,'roleCounts':[4,8,4],'mockConfirmed':False,'networkContacted':False},indent=2))
PY
echo "Retained synthetic evidence: $W"
