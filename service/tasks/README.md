# Secret typed task payload v1 (Blood)

Canonical private plaintext that an independently authenticated Secret envelope may carry. This is a data codec, not a new encryption implementation, task executor, authorization proof or actual provider connection. Untrusted task text remains data. Requested scope bits are requests only; an authenticated endpoint checks actual grants and explicit user authorization before effects.

Wire: ASCII STASKV01, one-byte operation tag, variant fields in fixed order. All digests are 32 bytes, nonzero; each text field is a little-endian u16 byte count followed by valid UTF-8. Control ASCII except LF/TAB and DEL is refused. Whole record capped at 4,352 bytes. Trailing/truncated data, unknown tags, invalid UTF-8, overlength text, zero commitments and noncanonical bytes refuse.

| Tag | Type | Fields |
|---|---|---|
| 1 | Offer | u8 requested scope mask 1..7, title ≤96 bytes, brief ≤4096 bytes |
| 2 | Accept | offer digest |
| 3 | Reject | offer digest, nonempty reason ≤512 bytes |
| 4 | Progress | offer digest, u8 percent 0..100, optional note ≤1024 bytes |
| 5 | Result | offer digest, result digest, optional summary ≤1024 bytes |
| 6 | ReceiptNotice | result digest, receipt commitment (not actual signed receipt) |
| 7 | Cancel | offer digest, nonempty reason ≤512 bytes |

Domain-separated payload digest: SHA256(ASCII SECRET_TYPED_PAYLOAD_V1 || canonical wire). The actual envelope's authenticated task/workspace/actor/sequence/expiry checks and the durable state machine remain separate. Receipt notices are only commitments, never proof of signature, correctness, acceptance, or Kaspa settlement. Results are not executable commands. Unicode is preserved without normalization; limits are UTF-8 byte bounds.

The independent Python oracle generates exact bytes and SHA-256 digests for all seven variants, including Unicode and multiline text. Native and VM Blood test groups verify all variants, every proper truncation, extra bytes, unknown tags, malformed UTF-8, length/scope/progress and zero-digest refusal. No caps granted. Integrate into Ivy's reviewed independent identity/delivery interface and root's transport; the currently verified V2 synthetic exchange still uses its original fixed fixture payloads. Do not claim this generic codec has already been integrated or connected to real agents.

From service/:
```sh
(cd tasks && python generate_vectors.py)
blood check tasks
blood lint tasks
blood test tasks --engine vm
blood test tasks --engine native --release
```
