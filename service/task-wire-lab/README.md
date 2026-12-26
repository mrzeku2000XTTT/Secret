# Secret generic typed encrypted-wire laboratory

Actual separate native Blood sender/receiver wire processes use the independently reviewed, pinned Ivy PR2 crypto and canonical envelope source. The new typed task codec is encoded inside the authenticated encrypted envelope, transmitted through the existing native Blood loopback relay, verified/decrypted on a separate process and reduced to a canonical payload hash. The seven kinds are offer, accept, reject, progress, result, receipt notice, cancel. This is a *wire* test with synthetic public deterministic fixture identity/key and independently fresh random nonce for each frame. It deliberately does not apply a task or evaluate permission/expiry/replay state. A signed synthetic frame is not a production identity or real permission, and a receipt notice is not a signed receipt or Kaspa anchor. No plaintext content, private packet or real credentials are published.

Stage exact existing public reviewed dependencies without copying a duplicate crypto engine into main. Clone Ivy's PR2 head aa10288afe323b7976c13b4a12cc111e186a80e1 in a separate checkout. From Secret service/:
```sh
python task-wire-lab/stage.py /path/to/reviewed/prototype-v2 task-wire-stage
cd task-wire-stage
blood check task-wire-lab
blood lint task-wire-lab
blood build secret.taskwire.main --release -o ../secret-task-wire
cd ..
blood build relay --release -o secret-relay
outer=$(readlink /proc/self/ns/net)
unshare --user --map-root-user --net --pid --fork --kill-child=KILL python task-wire-lab/verify_wire.py ./secret-task-wire ./secret-relay "$outer"
```

All 5 pinned Ivy dependency files are explicitly rehashed before staging. The actual isolated run exchanged all seven typed payloads with 42 distinct native wire process calls (valid seal/open plus bad signature, bad ciphertext, wrong expected kind, truncated plaintext controls), 14 real relay operations and 113 checks. Seven unique fresh nonces; exact independent payload digests match after receipt/decryption. No actual task effects, no concurrent agent benchmark and no production authentication. Replay resistance, identity rotation, authorization and durable execution are Ivy's separate state-layer integration work. The lab exports no plaintext, just digest results; do not use its public test keys for real messages.
