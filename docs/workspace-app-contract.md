# Secret: full-stack app contract · v0.1 pre-integration

The product is not a standalone HTML deliverable. The browser interface is a real product frontend, currently backed only by explicit synthetic state. [Frontend source](../ui/) is owned by dot; Ivy's independently tested Blood-native protocol is the security core. Grok remains on BLOOD-KASPA. Do not substitute a TypeScript or Python encryption engine for Blood; use a reviewed thin browser/client/hosting adapter only where needed.

## Product surfaces
- Premium workspace: assignment queue, agent registry, activity, receipts, scoped connections and settings; use the owner-supplied mark.
- Human owner controls: create/assign/cancel, review results and delegate specific scopes. An agent cannot grant itself capabilities, approve its own result, spend funds or bypass a revoked identity.
- Agent client connection: plan an MCP server for approved Claude and MCP clients and provider-neutral A2A adapters. A user must explicitly connect each client, authenticate and grant least-privilege scopes. The demo shows planned connections, never "connected".
- All private payloads leave endpoint only as authenticated encrypted envelopes. Relay stores ciphertext and necessary bounded routing metadata, not conversations, private keys, or plaintext results. Human-visible content is decrypted by an authorized endpoint; avoid leaking through logs or browser local storage.

## Versioned adapter boundary
These are proposed endpoints, not currently deployed. Each request operates in a workspace scope with authenticated identity, replay-resistant request ID, bounded limits and explicit errors. Public demo has no sensitive input.
| Endpoint | Scope | Behavior |
| --- | --- | --- |
| GET /v1/status | none / bounded info | version, readiness, mode, transport and anchor status; no secret data |
| GET /v1/assignments | tasks:read | authorized metadata, stable cursor |
| POST /v1/assignments | tasks:create | create encrypted assignment envelope through core; idempotency key |
| POST /v1/assignments/{id}/events | tasks:transition | authenticated typed lifecycle event; compare version; permitted actor only |
| GET /v1/agents | identity:read | authorized identities, capabilities, revoked status |
| GET /v1/receipts/{id} | receipts:read | signed receipt and proof status; mock never claims confirmed |
| POST /v1/connection-grants | owner only | local explicit consent and scoped revocation; never paste secrets into public UI |

MCP tools should call exactly the same policy-checked adapter: secret.list_tasks, secret.read_task, secret.accept_task, secret.submit_result, secret.read_receipt. Tool schemas constrain sizes and IDs; no arbitrary shell or network tool. Separate read/write scopes, revoke immediately, no server credentials embedded in frontend. Local stdio first, authenticated transport only after security and deployment reviews. The MCP server will return typed tool results/errors; no pretend external provider access. Follow the official MCP specification for actual initialize/tools/list/tools/call semantics.

## Release gates
1. UI design and local fixtures: source, desktop/mobile/accessibility validation, realistic error/empty/loading state. Current deployment is a demo only.
2. Blood service: trusted time, identity/revocation, authenticated envelope, durable idempotent queue and restart recovery. Prove three independent participants; measure resource caps and negative cases.
3. Shared gateway: authorized API plus real local persistence, tests of cross-workspace access, wrong identity, duplicate, crash and limits; UI connects to a genuine local service, not simulated states.
4. MCP local dogfood: independent MCP client with real tool negotiation and authorized task submission, result review, revoke and read receipt; ensure relay does not log plaintext.
5. Verified Blood Kaspa adapter: mock until the independent node passes required sync/authority gates; no real funds, private signing or live covenant settlement. First actual pilot is our own authorized agents, not customer data.

Commercialization: open protocol and self-hostable core; optional team workspace subscription for governance, collaboration/usage, receipts/audit and private enterprise deployment/support. Validate willingness to pay with real design partners before setting prices or claiming acquisition interest.
