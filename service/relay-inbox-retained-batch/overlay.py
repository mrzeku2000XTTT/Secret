#!/usr/bin/env python3
"""Plan a source-only overlay of the exact prior synthetic receipt-query receiver.

--verify-only reads and hashes source files, then reports the source plan.
--dest can create a new source-only receiver only after all pins pass. This
script never compiles, opens application state, or changes the input stage.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
PRIOR_MANIFEST_SHA = "7000294c81bbbe2a1e47aeec478d6f0a7e491b07b7f24a95b451aa5e381a9319"
REPLACED = {"archive_receipt.blood","multi.blood","package.blood","query.blood"}
NEW_SOURCE = {'archive_receipt.blood': '2c1f98fad1fb8c344f483b424aba5a26f99fc1a3eef450cf859f29d7055a5306', 'multi.blood': 'dc5c9cc44ab097ff6194a3cd7caf75e58d3c3635d6d03e67924a9958c028fe43', 'package.blood': '369e6f3c232b9edc0932d3efe7e54103b871cf1eaa67929f338b7de5d3a848e7', 'query.blood': '86e8cd76eba81e98c75cb8f78687cd97cfc8586bb06b77cbd364e4316b5f67f2', 'retained_batch.blood': '44b016cb09382f21b0235909f2e1e30765c4577c8c885ef46d6b228077bc9d4f', 'retained_batch_tests.blood': '02e21caf60a24977a1658414a86d5b21f8b0a8cf1e2b6648b0cd50822bccd6e3'}
def H(data):
    return hashlib.sha256(data).hexdigest()

def read_pin(path, expected):
    if not path.is_file() or path.is_symlink():
        raise SystemExit("not regular source")
    data = path.read_bytes()
    if H(data) != expected:
        raise SystemExit("source pin mismatch: " + path.name)
    return data

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--prior-receiver", required=True, type=Path)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--verify-only", action="store_true")
    mode.add_argument("--dest", type=Path)
    args = ap.parse_args()
    if not __debug__:
        raise SystemExit("Python assertions required")
    root = args.prior_receiver.absolute()
    if root.is_symlink() or not root.is_dir():
        raise SystemExit("prior source root required")
    root = root.resolve(strict=True)
    entries = {}
    for line in read_pin(HERE / "PRIOR-RECEIVER-SHA256.txt", PRIOR_MANIFEST_SHA).decode().splitlines():
        digest, rel = line.split("  ")
        p = PurePosixPath(rel)
        assert p.parts and not p.is_absolute() and ".." not in p.parts and str(p) == rel and rel not in entries
        entries[rel] = digest
    assert len(entries) == 62
    actual = set()
    for f in root.rglob("*"):
        if f.is_symlink():
            raise SystemExit("source symlink refused")
        if f.is_file():
            actual.add(f.relative_to(root).as_posix())
        elif not f.is_dir():
            raise SystemExit("nonregular input")
    assert actual == set(entries)
    files = {rel: read_pin(root / rel, digest) for rel, digest in entries.items()}
    for name, digest in NEW_SOURCE.items():
        path = "receipt-pipe/" + name
        assert (path in files) == (name in REPLACED)
        files[path] = read_pin(HERE / name, digest)
    assert len(files) == 64
    manifest = "".join(H(blob) + "  " + rel + "\n" for rel, blob in sorted(files.items()))
    if args.dest is not None:
        d = args.dest.resolve()
        assert not d.exists() and not d.is_relative_to(root) and not d.is_relative_to(HERE)
        d.mkdir(mode=0o700)
        for rel, data in files.items():
            p = d / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            with p.open("xb") as f:
                f.write(data)
    print(json.dumps({
        "exactPriorReceiverSourceFiles": len(entries),
        "unchangedFiles": len(entries)-4,
        "changedFiles": 4,
        "addedFiles": 2,
        "projectedReceiverSourceFiles": len(files),
        "projectedReceiverSourceManifestSHA256": H(manifest.encode()),
        "materializedSourceStage": args.dest is not None,
        "nativeCompilation": False,
        "runtimeTests": False,
        "publicNetwork": False,
    }, sort_keys=True))

if __name__ == "__main__":
    main()
