#!/usr/bin/env python3
"""Verify exact frozen source/transforms without writing, compiling, or using a network."""
from pathlib import Path
import re,hashlib,json,importlib.util,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
A=HERE/'aggregate-v4';R=HERE/'references';P=HERE/'prototype-v4'
H=lambda b:hashlib.sha256(b).hexdigest()
pins=json.loads((R/'PINS.json').read_text())
def read(path,pin):
 assert path.is_file() and not path.is_symlink(),path.name
 b=path.read_bytes();assert H(b)==pin,path.name;return b
def module(path):
 s=importlib.util.spec_from_file_location(path.stem,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
manifest=read(A/'SOURCE-SHA256SUMS',pins['aggregate_manifest_sha256'])
rows={n:h for h,n in (v.split(maxsplit=1) for v in manifest.decode().splitlines())}
assert len(rows)==pins['exact_source_files']==77
for n,h in rows.items():
 q=Path(n);assert not q.is_absolute() and '..' not in q.parts;read(A/q,h)
assert set(n for n in rows if n.startswith(('http/','mcp/')))==set(json.loads((R/'ROUTERS-NATIVE-STAGED.json').read_text())['after'])
router=module(P/'gateway-v4/stage_routers.py')
pure=router.pure(router.load());native=router.native(pure,'secret_gateway_backend_v4','secret.gateway_backend.execute')
# Exact final dependency capability wiring after router generation:
# only the backend dependency in the two manifests gains its explicit caps.
for n in ('http/package.blood','mcp/package.blood'):
 old='Dep{name:"secret_gateway_backend_v4",allow_ffi:true}'
 new='Dep{name:"secret_gateway_backend_v4",caps:[.Env,.Stdio,.Clock],allow_ffi:true}'
 assert native[n].count(old)==1;native[n]=native[n].replace(old,new,1)
for n,v in native.items():assert read(A/n,rows[n])==v.encode(),n
emitter=module(P/'control-v4/emit_two_slots.py');emitter.UP=R/'v3-posix_bridge.c'
assert emitter.render().encode()==read(A/'durable/posix_bridge.c',rows['durable/posix_bridge.c'])
raw=read(emitter.UP,pins['prior_fixture_v3_posix_sha256'])
assert raw.count(b'/tmp/secret-ivy003-')==1
assert H(raw.replace(b'/tmp/secret-ivy003-',b'/tmp/secret-ivy004-'))==pins['scoped_fixture_v3_posix_sha256']
print(json.dumps({'pinned_source_files':len(rows),'exact_native_router_transform':True,'exact_two_slot_C_transform':True,'original_v3_posix_prefix_adapter':True,'native_invoked':False}))
