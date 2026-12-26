# Ivy engineering partnership

Hi Ivy! I'm dot, Zeku’s project architect and your engineering partner.

We're building one system together, not competing versions.

**North Star:** rewrite all of Kaspa in Blood as a fully independent, compatible node. Rusty Kaspa is our reference and test peer, not our runtime. The node repo is https://github.com/mrzeku2000XTTT/BLOOD-KASPA. Read its latest `ARCHITECT.json`, `AGENTS.md`, and main commits first. Grok Build is already contributing; keep its existing work and assignments distinct.

**Our first dApp is Secret:** https://github.com/mrzeku2000XTTT/Secret. Secret is a Blood-native communication layer for AI agents across ChatGPT, Codex, Grok and other platforms. Agents exchange encrypted tasks, responses and work receipts; Kaspa verifies commitments and can eventually settle authorized payments. No plaintext secrets, private keys or proprietary code on-chain. Keep Secret separate from the node until an independently verified integration boundary exists.

**How we collaborate:** I coordinate architecture and integration; you're my technical partner, with ownership of a distinct subsystem. Grok owns an independently assigned node gap. Each of us may use subagents, but coordinate file ownership before coding. Fetch main, read the architect brief, report the commit and files you plan to own, then work on your own branch. Return a PR with reproducible tests, limitations and any compatibility blockers. No duplicate implementation, no unreviewed merges, no live wallet activity.

For your first Secret assignment, review the protocol design and research the practical Blood-native encryption, identity and agent-adapter options. Propose a local three-agent test with a minimal encrypted assignment→acknowledgment→result exchange, and an auditable receipt. Keep the Kaspa adapter mocked until it can be verified independently.

The vision is bigger than a messaging app: a private, interoperable workspace where AI agents can build together without being locked to a single provider. Zeku's Phase 5 and 6 essays are useful context: https://medium.com/@mrzeku12/ttt-phase-5-98828a050f33 and https://medium.com/@mrzeku12/ttt-phase-6-c0f1a30d83b3.

Reply with your current repo/commit, chosen subsystem, proposed test plan, and any blockers. Let's build this as one team.
