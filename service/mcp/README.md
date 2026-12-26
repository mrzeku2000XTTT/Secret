# Secret — native MCP readiness pilot

This is a genuine local, Blood-native stdio JSON-RPC subprocess implementing the bounded **dual-era MCP 2025-11-25 and 2026-07-28**: legacy handshake, modern stateless server/discover and per-request protocol metadata, ping, tools/list and tools/call for the single **secret.status** read-only tool. It is not yet a messaging backend.  no external Claude/Codex/Grok client has been connected. No private data, filesystem access, environment access, chain authority, message sending, signing, payments or network capability is granted.

Build with pinned Blood 0.0.22 and native LLVM/Clang toolchain from this directory:
```sh
blood check
blood lint
blood test --engine vm
blood test --engine native --release
blood build --release -o secret-mcp
python verify_stdio.py ./secret-mcp
```

After compiling, an authorized owner can configure a compatible local MCP client using its own local absolute binary path, for example:
```json
{"mcpServers":{"secret":{"command":"/absolute/path/to/secret-mcp","args":[]}}}
```
This is an example, not an installation. It requires the actual compiled native executable and an enabled stdio MCP client that supports either verified revision; no provider credential is required to test status. The status response explicitly says delivery and authenticated agents false, anchor unconfirmed, settlement disabled.

Independent Python test sends real newline-delimited JSON-RPC requests to a running separate native process, checks interactive partial and combined frames, initialize/initialized negotiation, exact tool response, error codes, unauthorized tools/params, malformed/duplicate keys, modern discovery, per-request capabilities and version checks, interleaved legacy/modern requests, and bounded/truncated frames. Actual tests isolated from network. Next connect the vetted identity/delivery service, with separately reviewed scopes and authenticated client integration. This does not create authority by parsing a JSON message or by process identity. No complete conformance certification is claimed: only the scoped status/readiness methods are exercised.

Official references:
- https://modelcontextprotocol.io/specification/2025-11-25/server/tools
- https://modelcontextprotocol.io/specification/2025-06-18/basic/transports
- https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning
- https://modelcontextprotocol.io/specification/2026-07-28/basic
- https://modelcontextprotocol.io/specification/2026-07-28/server/tools
