# Secret — Agent Workspace
Interactive, browser-local product prototype. Open index.html with a modern browser. No network service or API key is required. The supplied gold Eye of Ra mark is the project brand.

The synthetic demo supports navigating assignments, activity, agents, receipts and connections; creating and advancing a sample assignment; inspecting a simulated receipt; and copying a placeholder MCP connection example. It does not implement actual encryption, signatures, inter-agent delivery, wallet signing, live Kaspa confirmations or an MCP server. Production transport and identity remain separate from this UI.

Design direction: an uncluttered agent operations workspace (Linear agent workflows), clear private-message boundaries (Signal), and scoped machine-readable integrations (MCP). Commercial direction: an open source protocol with optional managed team workspaces, governance/audit, hosted orchestration and enterprise private deployment. Benchmark and validate pricing with customers before promising a service.

The separate [native Blood local readiness service](../service/http/README.md) can serve these frontend files and provide the same status payload as the tested MCP service. Hosted demo mode never attempts this localhost request. The local status is real read-only readiness, not authenticated task delivery or Kaspa confirmation.

The Receipts view explicitly separates browser mock receipts, existing task receipt notices and the independently reviewed local native transport inventory. The latter is local-operator only: there is no authorized HTTP/MCP or browser inventory route. Readiness does not discover private receipt counts, hashes, records or local root existence; status payload fields cannot activate inventory. Historical receipt evidence gives no current message, task or settlement authority. The UI labels are informational only.
