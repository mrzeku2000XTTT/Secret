# Secret — native MCP readiness pilot

This is a genuine local, Blood-native stdio JSON-RPC subprocess implementing the bounded **legacy MCP 2025-11-25** handshake, ping, tools/list and tools/call for the single **secret.status** read-only tool. It is not yet a messaging backend. Modern 2026-07-28 discovery is explicitly unsupported, and no external Claude/Codex/Grok client has been connected. No private data, filesystem access, environment access, chain authority, message sending, signing, payments or network capability is granted.

Build with pinned Blood 0.0.22 and native LLVM/Clang toolchain from this directory:
```sh
blood check
blood lint
blood test --engine vm
blood test --engine native --release
blood build --release -o secret-mcp
python verify_stdio.py ./secret-mcp
```

After compiling, an authorized owner can configure a legacy-capable local MCP client using its own local absolute binary path, for example:
```json
{"mcpServers":{"secret":{"command":"/absolute/path/to/secret-mcp","args":[]}}}
```
This is an example, not an installation. It requires the actual compiled native executable and an enabled stdio MCP client that supports the legacy revision; no provider credential is required to test status. The status response explicitly says delivery and authenticated agents false, anchor unconfirmed, settlement disabled.

Independent Python test sends real newline-delimited JSON-RPC requests to a running separate native process, checks interactive partial and combined frames, initialize/initialized negotiation, exact tool response, error codes, unauthorized tools/params, malformed/duplicate keys, unsupported discovery and bounded/truncated frames. Actual tests isolated from network. In future implement modern MCP 2026-07-28 per the official specification and connect it to the vetted identity/delivery service. This does not create authority by parsing a JSON message or by process identity.

Official references:
- https://modelcontextprotocol.io/specification/2025-11-25/server/tools
- https://modelcontextprotocol.io/specification/2025-06-18/basic/transports
- https://modelcontextprotocol.io/specification/2026-07-28/changelog
