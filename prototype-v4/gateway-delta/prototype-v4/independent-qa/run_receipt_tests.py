"""Run two independent native receipt checks using the supplied source; isolated, offline test workspace."""
import os,sys,tempfile,shutil,subprocess
from pathlib import Path
src=Path(sys.argv[1]).resolve()
blood=shutil.which(os.environ.get('BLOOD_EXE','blood'))
if not blood: raise SystemExit('Set BLOOD_EXE to your installed 0.0.22 compiler')
with tempfile.TemporaryDirectory(prefix='secret-ivy004-delivery-unit-') as tmp:
 t=Path(tmp)
 for n in ('provision','wire','crypto'):shutil.copytree(src/n,t/n)
 (t/'workspace.blood').write_text('Workspace {members:["wire","crypto","provision"],toolchain:"0.0.22"}\n')
 shutil.copyfile(Path(__file__).resolve().with_name('delivery_receipt_tests.blood'),t/'provision'/'delivery_tests.blood')
 subprocess.run([blood,'test','provision','--engine','native','--release','-k','accepted task receipt'],cwd=t,env=dict(os.environ,BLOOD_OFFLINE='1',BLOOD_TOOLCHAIN_AUTO='0',BLOOD_NO_VERDICT_CACHE='1'),check=True)
