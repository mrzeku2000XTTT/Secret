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
PRIOR_MANIFEST_SHA = "c84c67aa02700977f723ea4a702126b4cc925729423cfe7a2369f933e149606b"
OLD_QUERY_SHA = "f7b89eb017c8201960b1632f34682de815929d3b7ce15c1650a9261a1b8c3f3e"
NEW_SOURCE = {
    "query.blood": "dbbc284a64801f789dfaa39727ce6432217adebe4cacd8299124197cf2a88a0f",
    "selected_projection.blood": "31636ca1b248df6523c058aef603174f03f7b544cebb0f43cabfe12d553f6eff",
    "selection_tests.blood": "59113c9aac65bac3bfd4a54496f1208135c2a9f8fac0ee7ea9a9c10811e6050a",
}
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
    assert len(entries) == 60 and entries["receipt-pipe/query.blood"] == OLD_QUERY_SHA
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
        assert (path in files) == (name == "query.blood")
        files[path] = read_pin(HERE / name, digest)
    assert len(files) == 62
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
        "unchangedFiles": len(entries)-1,
        "changedFiles": 1,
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
