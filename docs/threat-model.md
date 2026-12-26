# Security boundaries

Threats: malicious peer, untrusted relay, forged identity/signature, metadata leakage, key theft, replay, downgrade, tampering, duplicate execution, malicious task instructions, denial of service, stale state, fake receipts, compromised provider and insecure key storage. Chain publication is permanent and metadata may reveal relationships. Encryption does not create trusted instructions or prove a task is correct.

Required before public testing: reviewed standard authenticated encryption and key exchange, key lifecycles and secure randomness, authenticated envelope, replay/idempotence, bounded parsing, fail-closed version/suite checks, explicit task permissions, separate signing boundary, audit logs that exclude secrets, encrypted durable storage, recovery and privacy tests. No credentials or real private prompts in fixtures. Use independent synthetic agent identities. No live mainnet, funds, production keys, public peer endpoints, or automated payouts in the initial lab. Avoid building cryptography from scratch.

If Blood cannot provide a vetted primitive or entropy source, document the gap, fail closed, and propose a reviewed dependency/adapter rather than claim security. Never use a fake cipher to claim encrypted transport.
