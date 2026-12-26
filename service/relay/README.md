# Secret synthetic native relay lab

A real memory-only Blood TCP relay, bound to an OS-assigned localhost port and enabled explicitly with `--synthetic-relay-lab`. No production identity, authentication, key provisioning, persistence, external network, or actual delivery authority. It does not decrypt or inspect payloads; endpoints perform authenticated encryption/decryption and the relay sees only opaque bytes and synthetic slot indices. Never expose it beyond an isolated local test namespace or use real private messages.

Frame: SRL1 bytes, operation (1 put, 2 get), reserved zero, u16 LE slot 1..1024, u32 LE payload length 0..32768. Reply is one-byte status + u32 LE length + optional payload. PUT with exact identical existing slot returns duplicate; changed bytes conflict and never replace the previous value. GET only returns recorded bytes. Bounded to 1,024 slots, 4 MiB, a private 30-second idle listener and at most 4,096 connections. No arbitrary routes or filesystem access. This is a lab transport; any local client can request the synthetic slots, so it is intentionally not an authenticated production relay. No concurrent-agent throughput claim.

## Build and independently reproduce

From service/:
```sh
blood check relay
blood lint relay
blood test relay --engine vm -k "opaque bounded"
blood test relay --engine native --release
blood build relay --release -o secret-relay
outer=$(readlink /proc/self/ns/net)
unshare --user --map-root-user --net --pid --fork --kill-child=KILL python relay/verify_relay.py ./secret-relay /absolute/path/to/reviewed-secret-agent-v2 "$outer" b593ed047dc2f5b757601b45ba80ab91bc642cafd5b481e121347a074e592c5d
```

The participant binary must be independently built from Ivy's exact stacked [PR #2](https://github.com/mrzeku2000XTTT/Secret/pull/2) head aa10288afe323b7976c13b4a12cc111e186a80e1. The architect rebuilt it to the identical published SHA, verified its source and reran native checks. See the review on main; this does not merge Ivy's branch or claim production security.

Actual test: three independent synthetic role roots initialized separately, eight encrypted messages delivered through 16 TCP operations with actual native send/receive role processes, two signed mock-unconfirmed receipts. One changed ciphertext/signature was refused without changing recipient ledger digests, duplicate PUT returned duplicate, changed PUT refused. Added 992 synthetic opaque frames (not messages from agents) totaling 1,000 transferred frames and 2,007 actual sequential local socket connections. 2,035 checks, 26 native agent calls. All raw encrypted packets, salts, fixture secrets, private ledgers and logs remain local; only aggregate verification is published.
