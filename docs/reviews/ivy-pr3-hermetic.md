# Secret V3 hermetic review

This is an independently maintained **synthetic-only review wrapper**, not a new agent runtime, provider integration, or production deployment. It leaves the Git object store and contributor branches read-only. It does not merge Ivy's three prototype branches. It does not implement SECRET-IVY-004.

The exact reviewed stack is V1 eefb4d84dab8d7547663de519887cadc917b8cfa, V2 aa10288afe323b7976c13b4a12cc111e186a80e1, V3 a72c243219fbddede6821f17906a72f6a857fb2d. The existing architect service workspace is d8aa7793e6875959e44d83db1589289360ef6219.

## Reproduce

Linux with unprivileged user/network/PID/mount namespaces, tmpfs, installed Blood 0.0.22, LLVM/native tools, libsodium 1.0.18 and Python's cryptography package is required. No fallback to public network or arbitrary local credentials. Prepare an offline-capable Git object store with the exact V1/V2/V3 objects (including the parents) and the historical service commit. If needed, obtain those public GitHub objects **before** running the isolated test; for example from an existing Secret clone:

    git fetch --depth=3 origin refs/pull/3/head
    git fetch --depth=1 origin d8aa7793e6875959e44d83db1589289360ef6219

Run from the Secret checkout containing this wrapper, substituting actual installed paths:

    python3 -I -B tools/verify_secret_v3_hermetic.py \
      --repo /path/to/existing/Secret \
      --blood /path/to/blood \
      --llvm-bin /path/to/llvm/bin \
      --llvm-bin /path/to/compiler-tools/bin \
      --llvm-lib /path/to/native/libraries

The wrapper uses only immutable Git source objects; no current checkout contents, credentials or local environment are forwarded to the reviewer. It creates a distinct mapped-user/PID/mount/network namespace, mounts a private tmpfs on /tmp and compiles and runs there. The pinned review tree has 112 files, covered by 111 review-ledger entries plus the ledger itself; there are 48 native source pins. The two V2 Python helper blob and SHA-256 identities are separately pinned. All 16 service pins must match before compiling. An explicit Python -I -B launcher verifies the actual helper module resolution rather than expecting a caller PYTHONPATH. The original V3 test code is unchanged. The relay is built from its **exact historical service workspace** with the original build target; a standalone package build can produce a different binary and must not silently substitute for the pinned relay.

The only output is a sanitized aggregate JSON receipt (see adjacent ivy-pr3-hermetic.json). In the isolated private tmpfs, the original reviewer creates ephemeral synthetic admin and endpoint roots and private root locator files; these never become artifacts and disappear when the namespace exits. Failure output contains phase/exit code, not raw credentials, keys, private messages, paths to synthetic roots, or runtime captures. No live provider, wallet, payment, Kaspa anchor or production authentication. This does not establish protection against whole-root rollback or hostile host/root, nor multi-root atomic rotation.

## Independent result

Blood 0.0.22 checks and zero lint findings. Relay rebuilt to its exact reviewed SHA256 00adbfe80abd629d34adece8fccf986ef63606010495f6e05fed3c086b6d9fe7. Fresh endpoint rebuilt to 926d541404020876fd44f901f22cd7692f1c54a3428f22469234da35c8d58d0c in two clean runs; this matches the architect’s earlier independent endpoint result, **not** Ivy’s reported binary SHA256 56df5986eacda91430d1b2c8d1f7cfcf9e0aa3a1282af640fab54bde222b5279. Do not claim cross-builder byte identity.

Both stock reviewer modes completed without a manually configured PYTHONPATH:

| Result | Lab | Real same-boot clock |
|---|---:|---:|
| Native subprocess calls | 180 | 111 |
| Assertions | 1,376 | 908 |
| Isolated TCP relay connections | 21 | 19 |
| Encrypted messages | 8 | 8 |
| Signed synthetic receipts | 2 | 2 |
| Freshness certificates verified | 27 | 19 |

Both receipt batches verified and all nine separate mode-substitution controls refused with all eight synthetic roots unchanged.

This is independent repeatability evidence for the fixed local synthetic scenario, not the authenticated service or MCP integration. SECRET-IVY-004 must still prove authorization-bound generic task operations through the actual local HTTP/MCP service and restart/retry with exactly one durable effect. Keep the memory-only relay and non-atomic rotation limitations explicit.


The architect then repeated the same public-source-only hermetic wrapper in a third fresh namespace. The complete sanitized aggregate JSON exactly matched the two worker runs. No new prototype branch was merged.
