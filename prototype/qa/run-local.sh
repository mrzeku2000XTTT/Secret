#!/usr/bin/env bash
# Run only synthetic test identities in an isolated Linux user/network namespace.
set -euo pipefail
if [[ $# != 1 ]]; then echo "Usage: bash prototype/qa/run-local.sh /absolute/path/to/secret-agent" >&2; exit 2; fi
bin=$(realpath "$1")
[[ -x "$bin" ]] || exit 2
w=$(mktemp -d /tmp/secret-ivy001-XXXXXXXX)
chmod 700 "$w"
export W="$w" BIN="$bin"
umask 077
unshare -Urn -- bash -eu -c '
for r in sender recipient worker; do "$BIN" --synthetic-local-v1 "$W" "$r" init - 1000; done
i=1
for pair in "sender recipient" "recipient sender" "recipient worker" "worker recipient" "worker recipient" "recipient worker" "recipient sender" "sender recipient"; do
  set -- $pair
  "$BIN" --synthetic-local-v1 "$W" "$1" send "$i" "$((1000+2*i))"
  "$BIN" --synthetic-local-v1 "$W" "$2" receive "$i" "$((1001+2*i))"
  i=$((i+1))
done
for r in sender recipient worker; do "$BIN" --synthetic-local-v1 "$W" "$r" status - 1018; done
' > "$w/process.log"
python3 - "$w" <<'PY'
import json,sys,pathlib
p=pathlib.Path(sys.argv[1])
rows=[json.loads(line) for line in (p/'process.log').read_text().splitlines()]
assert len(rows)==22 and all(r['ok'] and not r['networkContacted'] and not r['walletUsed'] and not r['anchorConfirmed'] for r in rows)
statuses={r['role']:r for r in rows if r['action']=='status'}
assert [statuses[r]['authenticatedMessages'] for r in ('sender','recipient','worker')]==[4,8,4]
assert statuses['sender']['parentStatus']==statuses['recipient']['parentStatus']=='Receipted'
assert statuses['recipient']['childStatus']==statuses['worker']['childStatus']=='Receipted'
assert len(list(p.glob('message-*.bin')))==8
print(json.dumps({'processCalls':22,'nativeRoles':3,'encryptedMessages':8,'allExitZero':True,'finalAuthenticatedCounts':[4,8,4],'receipts':'parent and child receipted','anchorStatus':'unconfirmed','networkContacted':False,'walletUsed':False},indent=2))
PY
echo "Retained synthetic evidence directory: $w"
