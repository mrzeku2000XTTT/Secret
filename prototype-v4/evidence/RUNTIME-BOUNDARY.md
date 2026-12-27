# SECRET-IVY-004: native local task ingress

Scope: loopback HTTP and stdio MCP acting on synthetic task state; not a network relay or a production agent connection. No public-network authority, wallet operation, provider, or settlement.

Source reconciliation against Secret main 507ba9b22201a73a2967f1de54bbac2717aad8f0:

| Existing dependency | Git blob |
| --- | --- |
| service/tasks/payload.blood | ab42459b10c879b6fdb68d98e2b142dd9f2c1e22 |
| service/tasks/package.blood | 576409681ac4bf934d622aebde51decf93ca5c6f |
| service/http/http.blood before additive gateway integration | 2f3c77825963a9d70c2d86faa6f1797af9ee3d3e |
| service/mcp/mcp.blood before additive gateway integration | 82585514735f146d1e35f7ec0a008ac78ee25740 |

The earlier frozen gateway used the canonical task codec, but forwarded a hex-encoded **plaintext** payload. Historical signed-request tests were not proof of encrypted service delivery. This change refuses plaintext writes, checks the endpoint's actual V3 envelope against its current signed membership/pair, and separately checks the caller's signature and scope against the decrypted canonical task. Packet scope includes workspace, task, sending member, peer, message identity, type, expiration, and expected task version. Read paths do not require an encrypted empty payload or receive a mutation receipt.

A successful local mutation returns its own signed **acceptance/delivery acknowledgement**. This does not authenticate an arbitrary application ReceiptNotice, prove an external recipient acted, prove a Kaspa receipt, or authorize a provider. A byte-identical unexpired retry rechecks current authority, returns the existing signed acknowledgement, and does not repeat the effect. After expiry or revocation, that response is not available to an old request.

Evidence is split: native parser groups, native scope/refusal cases, the independent receipt and revocation tests, the deterministic postcommit/pre-ack process-kill gate, and the architect's unchanged V3 hermetic prerequisite. Their counts should not be added into a progress percentage.

**Further work, not claimed here:** the V3 relay state machine tracks directional channel sequence, previously seen nonces per pair and the previous correlated message. This local gateway uses an expected task version and typed prior digests, and signs the exact accepted local action. It does not replace the V3 relay outbox, replay a complete authenticated wire journal, or implement all V3 relay ordering/replay semantics. The fixed V3 role demo must not be used as a shortcut for generic delivery. General relay interoperability needs those wire history checks bound to the same durable transaction as task acceptance, with concurrent-task/restart tests. The runtime serializes the selected local endpoint and inspects other owner-provisioned endpoints serially; it cannot promise instant revocation that has not reached a locally inspected endpoint. Owner provisioning/rotation and network operation are outside this test.
