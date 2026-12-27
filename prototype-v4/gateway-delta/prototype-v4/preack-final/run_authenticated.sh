#!/bin/sh
# Linux, only synthetic roots in an isolated loopback network namespace.
# Arguments: pinned service and fixture binaries, in order documented below.
set -eu
if [ "$#" -ne 4 ]; then
  echo "Usage: sh run_authenticated.sh <native-http> <native-mcp> <native-control> <native-test-sealer>" >&2
  exit 2
fi
here=$(dirname "$0")
outer=$(readlink /proc/self/ns/net)
exec unshare -Urn python3 -B "$here/verify_authenticated.py" --outer "$outer" \
 --http "$1" --http-sha 09258ee205086c4a9ae021963eb557eefac65d55f01873c84d5c08a462f02d10 \
 --mcp "$2" --mcp-sha 06d42c5763f7874cf4ff282be732b70fcd97aa75027db74efd70631a0863e6c8 \
 --control "$3" --control-sha 41dff5f5d4c95b7ef590d333bdedca96ae67741878f1de338a34523f6bb75002 \
 --sealer "$4" --sealer-sha 6d6e205794a4f26ab76126ff8b012251ebf46f5c1c4632a5e0e6aa9146c90bdb
