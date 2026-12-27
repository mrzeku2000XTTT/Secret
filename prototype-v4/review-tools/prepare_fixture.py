#!/usr/bin/env python3
"""Stage only the pinned synthetic V3 verifier helpers and original UI assets
from a supplied local Git object database, plus a verified V3 fixture executable.
No network, live state, credentials, or unreviewed files.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import stat
import subprocess

# These reviewed byte identities match the dependencies checked by the original
# QA client. V3/V2 helper blobs are from the reviewed a72c243219fb... tree;
# four UI blob objects match both main 507ba9b22201... and 5a3f3c9a5598....
FILES = (
    ("secret-ivy003/prototype-v3/review-v3/provision_oracle.py",
     "a32c41b8c647d3b522b692033c989b9bce928a19",
     "7317f060ef42b89433654b025c44f8e2ba386bc9c303672d105c8d47e3280246"),
    ("secret-ivy003/prototype-v3/review-v3/support.py",
     "797282faf012ccae31ab34048a6a52aaff505500",
     "31aadeef4937b333212f5fe0246ac140f76b04ce330f36fb54fa67d8e74d9e44"),
    ("secret-ivy003/prototype-v3/review/reference_kat.py",
     "df9dafe8ca18a7cfca39fd42b2e7584f13a362fe",
     "eee90c923abe2eb65e6550fc10fb64176c180d6bd321efefde79f80909e67d8d"),
    ("secret-ivy003/prototype-v3/review/wire_oracle.py",
     "a6dd95546ab3b16764d2f89d0d0e2f53628997c7",
     "07a1c2409eaaea4d4b5240cdc87734794fc64b04c2b9c59495a8881831405515"),
    ("gateway/aggregate-v4/ui/index.html",
     "23f3e56258963be7f3dbc27403db4483bbc4d796",
     "6bfb205fe37cf999996e83e234eeac716f2835e7ab4350e7667833e597bbafb6"),
    ("gateway/aggregate-v4/ui/styles.css",
     "48c843041cf2b3eb58454fcd82b99e44302e74ea",
     "d01a7946559476ed28d59f4a9ec2145497e9bf7aea56a53f84cd5dfb452f0876"),
    ("gateway/aggregate-v4/ui/app.js",
     "9b507e17901375e5c485ae1229e56d196f584400",
     "b9f7f2411b3a756b49b6ebf240cf3328e52ff0403d12ba72de5a101af4d4cdff"),
    ("gateway/aggregate-v4/ui/assets/secret-logo.png",
     "4d5954b35907396c2337d0226c504acee48a0296",
     "b17dd905477f08c9fadc8c70828ea24c7da580fc9ec6c9c92cb847f1c3708140"),
)
FILENAME = "gateway/aggregate-v4/endpoint-v4-fixture-native"
FIXTURE_SHA256 = "86e24ca2dcb55485bb5f3480cee07b7d42992e91d7260d1a22abdb942fa02eae"
H = lambda raw: hashlib.sha256(raw).hexdigest()
MAX_BYTES = 8388608


def require_path(x, file=False):
    p = x.absolute()
    if p.resolve(strict=True) != p or p.is_symlink():
        raise ValueError("symlink or loose path")
    s = p.stat()
    if not (stat.S_ISREG(s.st_mode) if file else stat.S_ISDIR(s.st_mode)):
        raise ValueError("wrong file type")
    return p


def load_fixture(p):
    p = require_path(p, True)
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        assert stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and 0 < s.st_size <= MAX_BYTES
        raw = f.read(MAX_BYTES + 1)
    assert H(raw) == FIXTURE_SHA256 and raw.startswith(b'\x7fELF')
    return raw


def load_git(db, key, expected):
    git = "/usr/bin/git"
    env = {"PATH":"/usr/bin:/bin", "LANG":"C", "LC_ALL":"C",
           "GIT_CONFIG_NOSYSTEM":"1", "GIT_CONFIG_GLOBAL":"/dev/null",
           "GIT_NO_LAZY_FETCH":"1", "GIT_NO_REPLACE_OBJECTS":"1"}
    cmd = [git, "--git-dir="+str(db), "-c", "protocol.allow=never",
           "cat-file", "blob", key]
    data = subprocess.run(cmd, env=env, capture_output=True, check=True, timeout=15).stdout
    assert 0 < len(data) <= MAX_BYTES and H(data) == expected
    assert hashlib.sha1(b"blob "+str(len(data)).encode()+b"\x00"+data).hexdigest() == key
    return data


def write_new(root, rel, raw, mode):
    p = root / rel
    p.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    assert p.parent.resolve(strict=True) == p.parent
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)
    assert H(p.read_bytes()) == H(raw)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--workspace", type=Path, required=True,
                   help="fresh isolated parent; existing freshly assembled gateway child")
    p.add_argument("--git-objects", type=Path, required=True,
                   help="offline Git database containing exact reviewed blobs")
    p.add_argument("--fixture", type=Path, required=True,
                   help="old scoped endpoint-v4-fixture-native (not a private state root)")
    a = p.parse_args()
    assert __debug__
    root = require_path(a.workspace)
    require_path(root / "gateway" / "aggregate-v4")
    require_path(root / "gateway" / "prototype-v4" / "preack-final")
    db = require_path(a.git_objects)
    require_path(db / "objects")
    # Do not overwrite or repair a pre-existing fixture; caller must use a
    # newly assembled workspace, and no path may re-enter the source tree.
    for rel in ("secret-ivy003", "gateway/aggregate-v4/ui", FILENAME):
        assert not (root / rel).exists() and not (root / rel).is_symlink()
    blobs = [(rel, load_git(db, oid, sha), 0o600) for rel, oid, sha in FILES]
    fixture = load_fixture(a.fixture)
    blobs.append((FILENAME, fixture, 0o700))
    os.umask(0o077)
    for rel, raw, mode in blobs:
        write_new(root, rel, raw, mode)
    print(json.dumps({"stagedPinnedHelpers":4, "stagedPinnedCurrentMainUiAssets":4,
                      "fixtureSha256":FIXTURE_SHA256, "verifiedFiles":len(blobs),
                      "networkAccessUsed":False, "privateStateCopied":False}, indent=2))

if __name__ == "__main__":
    main()
