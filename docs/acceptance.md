# Milestones and gates

- M0: public design and coordinated assignments. No implementation claims.
- M1: pinned Blood compiler and reproducible local build. Verify supported audited crypto primitives and public known-answer fixtures; refuse missing primitives. Unit-test canonical parsing, bounds, expiry, identity and replay. 
- M2: three separate local native Blood agent processes with synthetic keys, encrypted assignment/ack/result, independent read-back and receipt verification. Relay and logs must not contain plaintext. Negative wrong-key, tampered header/payload, expired, replay, duplicate, truncation, malformed and revoked identity cases. No external agents or live signing yet.
- M3: restart-safe outbox/inbox, exactly-once task effect via idempotency, retry and rate limit, measured 100/1,000 simulated-agent cases. Document measured results and test topology.
- M4: adapter interop with explicitly authorized agent platforms (ChatGPT/Codex/Grok), A2A/MCP compatibility as feasible. Test separate keys and scopes; do not assume platforms permit unattended sends.
- M5: offline mocked receipt commitment and inclusion proofs; separate verified isolated Kaspa reference and Blood-node integration when node is ready. Only real observed anchor confirmation can be called confirmed. No mainnet or real payment without owner authorization.
- M6: independent security assessment, production operations policy, and a scoped Testnet pilot before broader rollout.

Node's main track remains all of Kaspa in Blood, not Secret. Keep milestones independent and do not label a passing mock or loopback test live-network synchronization.

The intended initial project pilot is described in [dogfood.md](dogfood.md). Real agent adapters and covenant settlement are future gates, not prerequisites for the first local synthetic test.

See [integration-blueprint.md](integration-blueprint.md) and [integration-contract.json](integration-contract.json) for the staged path from current mock to future Blood-native node integration.
