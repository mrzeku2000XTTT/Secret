# Secret native localhost workspace readiness service

This is a real bounded native Blood backend pilot, not production hosting. It serves the already designed premium frontend from an explicitly supplied local directory, through an exact allowlist of four public assets, and returns the same native Blood readiness payload as MCP at GET /v1/status. The UI requests this endpoint only on HTTP 127.0.0.1. It reports a read-only native service only if the full expected fail-closed status shape matches. No demo connection is represented as real messaging.

Build from service/ (workspace root):
```sh
blood check http
blood lint http
blood test http --engine vm
blood test http --engine native --release
blood build http --release -o secret-http
./secret-http --local-readiness ../ui
```

The process prints the OS-assigned loopback URL and closes after 64 requests or a 30s idle interval. It does not start any public server. Use only synthetic/public demo assets, never private data. It accepts no cookies, bearer credentials, body transfer, external Host/Origin, arbitrary paths or write operations; local request reading is bounded. The status is public/non-sensitive, not proof of user identity or node authority. No current network, wallet, signing, encrypted message delivery or persisted task state is available. Do not expose the lab to the public Internet. The hosted frontend stays explicitly a demo.

Independent test from service/ in a fresh user/net/PID namespace: capture the outer network namespace before entering and run `unshare --user --map-root-user --net --pid --fork --kill-child=KILL python http/verify_http.py ./secret-http ../ui "$outer"`. The script refuses non-isolated namespaces and sets up only loopback. It verifies the exact four served assets, live Blood JSON status, refusal of DNS-rebinding/foreign origin/auth/write requests, unexpected paths, fragmented HTTP headers and continued readiness. No actual provider, payment or personal data.

This service and MCP share the same source readiness function; authentication, durable encryption and scoped actual tasks remain Ivy's reviewed protocol integration gate. The browserless UI test is not a visual browser test.
