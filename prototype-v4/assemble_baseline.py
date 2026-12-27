#!/usr/bin/env python3
"""Offline, deterministic assembly from reviewed Git blobs. No credentials, fetch, automatic install or service startup."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
MAIN = "5a3f3c9a559843c0dc8b4dbf8715ee6da9bc81e2"
V3 = "a72c243219fbddede6821f17906a72f6a857fb2d"
FROZEN = "9582248413845f9ffe04857a2e9d119f74e1d781f881111ac9610c8577727096"

def require(ok, msg):
    if not ok:
        raise SystemExit(msg)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def blob_sha(b):
    return hashlib.sha1(b"blob " + str(len(b)).encode("ascii") + b"\x00" + b).hexdigest()

def rel(s):
    p = PurePosixPath(s)
    require(isinstance(s,str) and p.parts and not p.is_absolute() and str(p)==s
            and ".." not in p.parts and re.fullmatch(r"[a-zA-Z0-9_./-]+", s), "bad source path")
    return p

def load_module(path):
    spec=importlib.util.spec_from_file_location(path.stem, path)
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m

def main():
    require(not sys.flags.optimize, "Assertions in the pinned transforms must stay on; omit -O.")
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", required=True, type=Path, help="Local Git object store with Secret main and reviewed PR3; no network.")
    p.add_argument("--dest", required=True, type=Path, help="New directory, not inside source tree.")
    args=p.parse_args();repo=args.repo.resolve(strict=True);dest=args.dest.resolve()
    require(not dest.exists() and dest!=HERE and HERE not in dest.parents and dest!=repo and repo not in dest.parents,
            "Choose a fresh output directory outside the source and the input repository.")
    env={"LC_ALL":"C", "PATH":os.defpath, "GIT_NO_REPLACE_OBJECTS":"1",
         "GIT_NO_LAZY_FETCH":"1", "GIT_CONFIG_NOSYSTEM":"1", "GIT_CONFIG_GLOBAL":os.devnull,
         "GIT_OPTIONAL_LOCKS":"0", "GIT_TERMINAL_PROMPT":"0"}
    gitdir=Path(subprocess.check_output(["git","-C",str(repo),"rev-parse","--absolute-git-dir"],env=env,text=True).strip()).resolve()
    require(gitdir!=dest and gitdir not in dest.parents,"Output must be outside the Git directory.")
    root=subprocess.run(["git","-C",str(repo),"rev-parse","--show-toplevel"],env=env,capture_output=True,text=True)
    if root.returncode==0:
        worktree=Path(root.stdout.strip()).resolve();require(worktree!=dest and worktree not in dest.parents,"Output must not modify the source checkout.")
    def get(spec, mode=None):
        cmd=["git","-c","protocol.allow=never","-C",str(repo),"cat-file"]
        return subprocess.check_output(cmd+[mode or "blob",spec], env=env)
    manifest=json.loads((HERE/"baseline-map.json").read_text())
    require(manifest["format"]==1 and (manifest["main"],manifest["v3"])==(MAIN,V3), "Wrong base/ref pair.")
    for ref in (MAIN,V3):
        require(get(ref,"-t")==b"commit\n","Missing pinned upstream commit.")
    files=manifest["files"]
    require(len(files)==133 and files["SHA256SUMS"]["sha256"]==FROZEN,"Unexpected original source manifest.")
    want=files["SHA256SUMS"];require(want["kind"]=="included","Bad manifest provenance.")
    ledger=(HERE/"baseline/SHA256SUMS").read_bytes()
    require(sha(ledger)==FROZEN,"Changed original SHA256SUMS.")
    declared={s.split("  ",1)[1][2:]:s.split("  ",1)[0] for s in ledger.decode().splitlines()}
    declared["SHA256SUMS"]=FROZEN
    require(declared=={str(rel(n)):e['sha256']for n,e in files.items()}, "File set/digests changed.")
    dest.mkdir(parents=True,mode=0o700,exist_ok=False)
    def save(n,b):
        require(sha(b)==files[n]['sha256'],"Digest mismatch: "+n)
        target=dest/rel(n);target.parent.mkdir(parents=True,exist_ok=True)
        with target.open("xb") as f: f.write(b)
    for n,e in files.items():
        kind=e["kind"]
        if kind in ("main","v3"):
            path=rel(e["path"]);pin=MAIN if kind=="main" else V3
            b=get(pin+":"+str(path));require(blob_sha(b)==e["git_blob"],"Wrong Git blob "+n);save(n,b)
        elif kind=="included":
            f=HERE/"baseline"/rel(n);require(f.is_file() and not f.is_symlink(),"Missing release source");save(n,f.read_bytes())
        else: require(kind in ("copy","transform"),"Unsupported source origin.")
    for n,e in files.items():
        if e["kind"]=="copy":save(n,(dest/rel(e["path"])).read_bytes())
    router=load_module(dest/"prototype-v4/gateway-v4/stage_routers.py")
    adapted=router.native(router.pure(router.load()),"secret_gateway_backend_v4","secret.gateway_backend.execute")
    for n in ("http/package.blood","mcp/package.blood"):
        old='Dep{name:"secret_gateway_backend_v4",allow_ffi:true}'
        require(adapted[n].count(old)==1,"Unexpected dependency shape")
        adapted[n]=adapted[n].replace(old,'Dep{name:"secret_gateway_backend_v4",caps:[.Env,.Stdio,.Clock],allow_ffi:true}',1)
    for n in ("http/http.blood","http/package.blood","mcp/mcp.blood","mcp/package.blood"):
        save("aggregate-v4/"+n,adapted[n].encode())
    emit=load_module(dest/"prototype-v4/control-v4/emit_two_slots.py")
    emit.UP=dest/"references/v3-posix_bridge.c"
    save("aggregate-v4/durable/posix_bridge.c",emit.render().encode())
    require(all(sha((dest/n).read_bytes())==h for n,h in declared.items()),"Not all sources reconstructed")
    print(json.dumps({"assembled_files":len(files),"sha256sums":FROZEN,"native_tests_run":False,
                      "encrypted_gateway_acceptance_claimed":False},sort_keys=True))
if __name__=="__main__": main()
