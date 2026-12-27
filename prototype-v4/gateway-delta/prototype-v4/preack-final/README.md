# Native process crash after commit and before reply

## Corrected encrypted gateway (primary acceptance evidence)

See `ACTUAL-AUTHENTICATED-PREACK.json` and `verify_authenticated.py`. Given the rebuilt candidate’s four pinned executables, the ordinary scoped V3 test endpoint fixture, its verifier dependencies and original repository UI assets, run:

    sh prototype-v4/preack-final/run_authenticated.sh <http> <mcp> <control> <sealer>

Unlike the separately preserved baseline below, the corrected services consume the actual V3 encrypted envelope and atomically save the accepted task and a signed effect receipt. The verifier inspects the complete physical replay record under the normal reader lock and verifies its SECRCP01 signature using an independent Ed25519 library. A new process accepts the identical original JSON-RPC line (same request ID, authorization, challenge and ciphertext), returns the same stored signature and changes no durable bytes. A separately authorized HTTP retry on loopback also returns that same stored signature and version. Exactly one task, one target operation row and one signed effect receipt remain. The original signed request with different, independently sealed ciphertext and a raw plaintext payload are both refused without changing state. A fresh HTTP process reads the same task after another restart. This was an unexpired request in a current fixture scope: not a license to replay after expiry, revocation or registry changes. The signature is the provisioned member’s acknowledgement that its local gateway accepted the operation. It is **not** an independent recipient acknowledgement, a provider job execution, a Kaspa anchor or production security evidence.

## Earlier baseline and test mechanics (not the final candidate)


Run from the V4 build root, with the exact pinned baseline binaries and pinned V3 fixture, QA helpers and original UI assets beside this directory:

    outer=$(readlink /proc/self/ns/net)
    unshare -Urn python3 -B prototype-v4/preack-final/verify_preack.py --outer "$outer"

The test owns a fresh MCP child and its response pipe. After standard initialization, the test fills the previously empty pipe to the kernel's measured capacity with a known marker. It sends the legitimate target request and does not read the pipe. The child cannot emit even the first response byte. Before killing the child, the test obtains the workspace's real shared lock after native commit, parses the checksummed ledger independently, and verifies that the exact request ID, operation, mutation row and retired challenge are present, with no pending file. After SIGKILL it checks the entire pipe through EOF: **all bytes are its own marker**. An unmodified, newly started native process then reads the committed task and services authorized retries. This uses neither timing/inotify luck nor code injection, fake writes, test hooks, or shell-wide signals.

Two independent host-clock runs: one commits creation of a local task; one commits its terminal receipt notice after prior HTTP and MCP task events. Replaying the original identical signed request on the cold MCP process is **denied**, without any disk changes. Reauthorizing exactly the same application operation (same task, expected version, payload and request ID) through MCP, then loopback HTTP, returns the same saved mutation both times. The physical ledger still contains one target replay row and one task at the same version; the terminal case stores and returns exactly one receipt **notice**. The native baseline explicitly reports that notice as not signature-verified and not anchored. The initial challenge is single-use; this does **not** prove successful byte-identical recovery without a fresh authorization or encrypted delivery on that baseline.

This is a native child-process crash, not host power loss. The application never executes arbitrary user programs. No provider, funds, external peer, credentials or wallet involved. Actual binary digests are recorded in the result. Fixtures and signed requests were generated in a private isolated workspace and are deliberately not bundled. The independent existing QA helpers and known synthetic fixtures are reused, not replaced.
