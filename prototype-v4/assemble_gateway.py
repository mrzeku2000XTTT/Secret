#!/usr/bin/env python3
"""Assemble a verified overlay on the existing authenticated gateway, without writing the user's Secret checkout. Never fetches, builds, or starts a service."""
import argparse, hashlib, json, os, re, subprocess, sys
from pathlib import Path, PurePosixPath
HERE=Path(__file__).resolve().parent
H=lambda s:hashlib.sha256(s).hexdigest()
def die(msg):raise SystemExit(msg)
def safe(s):
    if not isinstance(s,str) or not re.fullmatch(r'[A-Za-z0-9_./-]+',s):die("Unsafe path.")
    q=PurePosixPath(s)
    if not q.parts or q.is_absolute() or '..'in q.parts or '.'in q.parts or str(q)!=s:die("Noncanonical relative path.")
    return q
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo',required=True,type=Path,help='Local Secret Git object store, includes exact main and V3')
    ap.add_argument('--dest',required=True,type=Path,help='Output directory must not exist and must not be inside this source tree')
    a=ap.parse_args()
    if sys.flags.optimize:die("Do not use -O.")
    spec=HERE/'gateway-changes.json'
    if not spec.is_file():die("No frozen gateway overlay is present. Nothing to assemble.")
    d=json.loads(spec.read_text())
    if (d.get('format')!=1 or d.get('base_sha')!='5a3f3c9a559843c0dc8b4dbf8715ee6da9bc81e2'
            or d.get('baseline_manifest')!='9582248413845f9ffe04857a2e9d119f74e1d781f881111ac9610c8577727096'
            or not d.get('changes')):die("Wrong source manifest.")
    repo=a.repo.resolve(strict=True);dest=a.dest.resolve()
    # Assemble the unchanged reference first and check every path at its original digest.
    subprocess.run([sys.executable,'-I','-B',str(HERE/'assemble_baseline.py'),'--repo',str(repo),'--dest',str(dest)],check=True)
    changes=[]
    for name,record in sorted(d['changes'].items()):
        q=safe(name);blob=HERE/'gateway-delta'/q;target=dest/q
        if not blob.is_file() or blob.is_symlink():die('Missing exact release source: '+name)
        raw=blob.read_bytes()
        if H(raw)!=record['sha256']:die('Changed overlay: '+name)
        if record['before'] is None:
            if target.exists():die('New path collides: '+name)
        elif not target.is_file() or target.is_symlink() or H(target.read_bytes())!=record['before']:die('Wrong base bytes: '+name)
        changes.append((target,raw))
    for target,raw in changes:
        target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
    # The historical manifest intentionally describes the source *before* this overlay.
    # Verify the new tree against a separate flat manifest; never claim original binary equality.
    manifest=HERE/'gateway-source.sha256';raw=manifest.read_bytes()
    if H(raw)!=d['source_manifest_sha256']:die("Wrong final source inventory")
    pins={str(safe(n)):p for p,n in (ln.split('  ',1) for ln in raw.decode().splitlines())}
    actual={p.relative_to(dest).as_posix():H(p.read_bytes()) for p in dest.rglob('*') if p.is_file()}
    if actual!=pins:die("Unexpected contents in reconstructed gateway; do not build.")
    print(json.dumps(dict(gateway_sources_match=True,files=len(actual),changes=len(changes),native_executed=False),sort_keys=True))
if __name__=='__main__':main()
