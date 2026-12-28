#!/usr/bin/env python3
"""Exact source-only overlay of the earlier synthetic multi-inbox receiver.
No compilation, runtime test, application state, private fixture or network.
--verify-only plans in memory; --dest allows a separate new source stage
when a later independent tester is authorized.
"""
import argparse,hashlib,json
from pathlib import Path,PurePosixPath
HERE=Path(__file__).resolve().parent
PRIOR_MANIFEST_SHA="52052cecd3765c66b02e36560cfc0865cc5c9feee8af2a32e737d5159d4e828e"
OLD_MULTI_SHA="a4529d5c69d2e6529e16d820cccc1528c4c834d99b04216d3c2e14ce37d0db58"
NEW_SOURCE={
 "multi.blood":"bf6a739507cfdce6c980201c1bcfa73c43b4299ee66c4c9caa213f4cca9ed585",
 "roster_template.blood":"e3a52a87adc37cc1fe852e80ea6aff2e381783bf7c9738d940f04ea8ea1bc970",
 "roster_template_tests.blood":"aef6726f6dec7f34fedc631595a7dc3c88960a7bd664e3b785a5c558d93be620",
}
def H(data):return hashlib.sha256(data).hexdigest()
def read_pin(path,expected):
 if not path.is_file()or path.is_symlink():raise SystemExit("not regular source")
 data=path.read_bytes()
 if H(data)!=expected:raise SystemExit("source pin mismatch: "+path.name)
 return data
def main():
 ap=argparse.ArgumentParser(description=__doc__)
 ap.add_argument("--prior-receiver",required=True,type=Path)
 mode=ap.add_mutually_exclusive_group(required=True)
 mode.add_argument("--verify-only",action="store_true");mode.add_argument("--dest",type=Path)
 a=ap.parse_args()
 assert __debug__
 root=a.prior_receiver.absolute()
 if root.is_symlink()or not root.is_dir():raise SystemExit("prior source root required")
 root=root.resolve(strict=True)
 entries={}
 for line in read_pin(HERE/"PRIOR-RECEIVER-SHA256.txt",PRIOR_MANIFEST_SHA).decode().splitlines():
  digest,rel=line.split("  ")
  p=PurePosixPath(rel)
  assert p.parts and not p.is_absolute() and ".." not in p.parts and str(p)==rel and rel not in entries
  entries[rel]=digest
 assert len(entries)==59 and entries["receipt-pipe/multi.blood"]==OLD_MULTI_SHA
 actual=set()
 for f in root.rglob("*"):
  if f.is_symlink():raise SystemExit("source symlink refused")
  if f.is_file():actual.add(f.relative_to(root).as_posix())
  elif not f.is_dir():raise SystemExit("nonregular input")
 assert actual==set(entries)
 files={rel:read_pin(root/rel,digest) for rel,digest in entries.items()}
 for name,digest in NEW_SOURCE.items():
  rel="receipt-pipe/"+name
  assert (rel in files)==(name=="multi.blood")
  files[rel]=read_pin(HERE/name,digest)
 assert len(files)==61
 manifest="".join(H(blob)+"  "+rel+"\n" for rel,blob in sorted(files.items()))
 if a.dest is not None:
  d=a.dest.resolve()
  assert not d.exists()and not d.is_relative_to(root)and not d.is_relative_to(HERE)
  d.mkdir(mode=0o700)
  for rel,data in files.items():
   p=d/rel;p.parent.mkdir(parents=True,exist_ok=True)
   with p.open("xb") as f:f.write(data)
 print(json.dumps({"priorExactReceiverSourceFiles":len(entries),"unchangedFiles":58,"changedFiles":1,"addedFiles":2,
                   "projectedFiles":len(files),"projectedReceiverManifestSHA256":H(manifest.encode()),
                   "materializedStage":a.dest is not None,"compilerInvoked":False,"runtimeTestsExecuted":0,
                   "newCredentials":False,"publicNetwork":False},sort_keys=True))
if __name__=="__main__":main()
