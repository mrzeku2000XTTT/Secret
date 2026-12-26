"""Stage exact already reviewed Secret PR2 and current pure receipt batch; no network."""
import hashlib,sys,pathlib,shutil,json
src=pathlib.Path(sys.argv[1]).resolve();dest=pathlib.Path(sys.argv[2]).resolve()
here=pathlib.Path(__file__).resolve().parent
assert not dest.exists()
pins={
"crypto/crypto.blood":"4ce3167d36d158680113cc56053b692c1831c917d0b8ac779e7ea36c457e4e1b",
"crypto/package.blood":"c60e76d724233f2b72fc7783c6d26ea8aaee0f524352f0429c71393380d008bf",
"crypto/sodium_bridge.c":"98e74575ad60a6ea2abf187600719a61c02646bd11e84728ac29992b2204a7ab",
"envelope/wire/package.blood":"e59f225063ddc3347b9af8cf29cc63950247848b6151a8acdd17c070b1f109b7",
"envelope/wire/wire.blood":"31d3a540d97da6ff82be0eb2203018325d4cc3a70d779fe331024de95847308c"
}
H=lambda b:hashlib.sha256(b).hexdigest()
for path,expected in pins.items():
 p=src/path;data=p.read_bytes();assert H(data)==expected
 q=dest/path;q.parent.mkdir(parents=True,exist_ok=True);q.write_bytes(data)
for package,files in [('receipts',['package.blood','batch.blood']),('receipt-wire-lab',['package.blood','entry.blood'])]:
 for name in files:
  q=dest/package/name;q.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(here.parent/package/name,q)
(dest/'workspace.blood').write_text('Workspace{members:["crypto","envelope/wire","receipts","receipt-wire-lab"],toolchain:"0.0.22"}\n')
print(json.dumps({'verified_reviewed_dependency_files':len(pins),'scope':'exact public PR2 dependencies, no copied private data'},sort_keys=True))
