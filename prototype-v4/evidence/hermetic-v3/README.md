# SECRET-IVY-004 prerequisite: unmodified architect verifier

The V3 dependency passed a fresh run of the architect’s existing [`tools/verify_secret_v3_hermetic.py`](https://github.com/mrzeku2000XTTT/Secret/blob/507ba9b22201a73a2967f1de54bbac2717aad8f0/tools/verify_secret_v3_hermetic.py) from Secret main commit `507ba9b22201a73a2967f1de54bbac2717aad8f0`. Git blob `7848700a27683e3039e37b2ba6b9b0969a790b92`; script SHA-256 `88b29d3a56d21c1d79a4b8b0066b8a74fb76c8efa3d334be6dcf565fb27fd01c`. No replacement verifier or change to the V3 source was used.

The original program exited **0**. `architect-verifier.stdout.json` is its exact stdout (SHA-256 `71409a6766f17bd107c1c66635683baa3eb51a021709fe5c0700d5449e6c3395`). It records both modes: lab 180 calls/1,376 checks; same-boot host clock 111 calls/908 checks. Totals: 291 calls, 2,284 checks, 40 loopback relay connections, 16 encrypted messages, four signed mock receipts, 46 verified freshness certificates, two verified mock receipt batches. Nine cross-mode refusals preserved private roots. The fresh endpoint digest matches the architect’s independent reference, not Ivy’s initial published endpoint digest; the relay matched its pinned binary. No endpoint cross-builder byte-identity claim.

To reproduce, follow [`docs/reviews/ivy-pr3-hermetic.md`](https://github.com/mrzeku2000XTTT/Secret/blob/507ba9b22201a73a2967f1de54bbac2717aad8f0/docs/reviews/ivy-pr3-hermetic.md). Prestage exact public Git objects, compiler and linker outside `/tmp`. From the pinned checkout:

```sh
env -i PATH=/usr/bin:/bin LANG=C /usr/bin/python3 -I -B tools/verify_secret_v3_hermetic.py \
  --repo "$OFFLINE_SECRET_OBJECTS" --blood "$BLOOD" \
  --llvm-bin "$LLVM19_BIN" --llvm-bin "$COMPILER_TOOLS_BIN" --llvm-lib "$LLVM19_LIB"
```

The recorded test used a new private mount/PID/network namespace and tmpfs. It did not contact providers, wallets, a Kaspa node or a public network. This is the V3 prerequisite, **not** evidence that the V4 HTTP/MCP crash-before-ack transition works; the latter needs its own receipt.
