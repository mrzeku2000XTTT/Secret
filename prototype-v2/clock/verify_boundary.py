#!/usr/bin/env python3
"""Independent actual OS ABI + foreign package authority boundary checks.
Never print host times, boot identity, boot tag or any system identifier.
"""
import ctypes, hashlib, json, pathlib, shutil, struct, subprocess, tempfile, time, uuid
H=pathlib.Path(__file__).resolve().parent
S=lambda b:hashlib.sha256(b).hexdigest()

def run(argv,cwd):
    p=subprocess.run(argv,cwd=cwd,capture_output=True,text=True)
    return p.returncode,p.stdout+p.stderr

def abi(root):
    lib=root/'clockabi.so'
    rc,log=run(['cc','-std=c11','-Wall','-Wextra','-Werror','-shared','-fPIC','-o',str(lib),str(H/'posix_clock.c')],root)
    assert rc==0,log
    f=ctypes.CDLL(str(lib)).secret_clock_snapshot
    f.argtypes=[ctypes.POINTER(ctypes.c_uint8),ctypes.c_size_t]
    f.restype=ctypes.c_int32
    boot=uuid.UUID(pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()).bytes
    assert len(boot)==16 and any(boot)
    observed=0
    prior_wall=0
    prior_after=0
    for _ in range(64):
        raw=(ctypes.c_uint8*40)()
        outer_before=time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        wall_before=time.time_ns()
        assert f(raw,40)==0
        wall_after=time.time_ns()
        outer_after=time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        b,wall,before,after=struct.unpack('<16sQQQ',bytes(raw))
        assert b==boot
        assert outer_before<=before<=after<=outer_after
        assert wall_before<=wall<=wall_after
        assert prior_wall<=wall and prior_after<=before
        assert after-before<=100_000_000
        prior_wall=wall;prior_after=after
        observed+=1
    for invalid_size in [0,1,39,41,42]:
        guard=(ctypes.c_uint8*48)(*([165]*48))
        assert f(guard,invalid_size)==-1 and bytes(guard)==bytes([165]*48)
    assert f(None,40)==-1
    return {'native_abi_compiled_werror':True,'independent_host_bracket_comparisons':observed,
        'wrong_buffer_and_null_refusals':6,'actual_boot_matches_kernel_uuid':True,
        'system_identifiers_disclosed':False,'external_network':False}

def consumer(root):
    c=root/'clock';c.mkdir()
    for n in ['clock.blood','posix_clock.c','package.blood']:
        shutil.copyfile(H/n,c/n)
    rogue=root/'probe';rogue.mkdir()
    (rogue/'package.blood').write_text('Package{name:"boundary_probe",src:".",caps:[],deps:[Dep{name:"secret_clock",allow_ffi:true}]}\n')
    (root/'workspace.blood').write_text('Workspace{members:["clock","probe"],toolchain:"0.0.22"}\n')
    source=rogue/'probe.blood'
    cases={
        'positive_lab_consumer':('pub fn lab()->Result<(),secret.clock.ClockError>{let n=secret.clock.lab_now(101)?;let a=secret.clock.start_lab(n);let t=secret.clock.advance_lab(n,a)?;secret.clock.check_expiry_lab(t,102)}','ok'),
        'positive_host_consumer':('pub fn host(prior:secret.clock.RuntimeAnchor)->Result<(),secret.clock.ClockError> needs{secret.clock.ClockSource}{let n=secret.clock.read_runtime()?;let t=secret.clock.advance_runtime(n,prior)?;secret.clock.check_expiry_runtime(t,secret.clock.runtime_tick_seconds(t)+1)}','ok'),
        'forge_checked_tick':('pub fn forge(a:secret.clock.RuntimeAnchor)->secret.clock.RuntimeTick{secret.clock.RuntimeTick{anchor:a}}','privacy'),
        'lab_tick_as_runtime':('pub fn forge(t:secret.clock.LabTick)->Result<(),secret.clock.ClockError>{secret.clock.check_expiry_runtime(t,102)}','type'),
        'raw_host_now_as_runtime':('pub fn forge(t:secret.clock.RuntimeNow)->Result<(),secret.clock.ClockError>{secret.clock.check_expiry_runtime(t,102)}','type'),
        'parsed_anchor_as_runtime':('pub fn forge(t:secret.clock.RuntimeAnchor)->Result<(),secret.clock.ClockError>{secret.clock.check_expiry_runtime(t,102)}','type'),
        'private_host_decoder':('pub fn forge(b:[u8])->Result<secret.clock.RuntimeNow,secret.clock.ClockError>{secret.clock.decode_host(b)}','privacy'),
        'forge_lab_tick_into_runtime_via_conversion':('pub fn forge(t:secret.clock.LabTick)->secret.clock.RuntimeTick{t}','type'),
    }
    results={}
    for name,(snippet,expected) in cases.items():
        source.write_text('namespace boundary.probe\n'+snippet+'\n')
        rc,log=run(['blood','check','probe'],root)
        low=log.lower()
        if expected=='ok':assert rc==0,(name,log)
        elif expected=='privacy': assert rc!=0 and any(k in low for k in ['privacy_violation','unbound_name','private','not visible','unresolved','not found','unknown']), (name,log)
        else: assert rc!=0 and any(k in low for k in ['type_mismatch','mismatch','expected']), (name,log)
        # Exact source diagnostics only, sanitized path; no host identifiers.
        results[name]={'expected':expected,'returncode':rc,'diagnostic':log.replace(str(root),'<fixture>'),'source_sha256':S(source.read_bytes())}
    return results

def main():
    with tempfile.TemporaryDirectory(prefix='secret-clock-boundary-') as tmp:
        root=pathlib.Path(tmp)
        a=abi(root)
        b=consumer(root)
    report={'source_pins':{n:S((H/n).read_bytes())for n in ['clock.blood','posix_clock.c','package.blood','tests.blood']},'abi':a,'foreign_package':b,
        'claims':'isolated local OS trust and type boundary only; no secure time service or production authority'}
    (H/'BOUNDARY-ACTUAL.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print('Independent 64 host bracket matches, 6 ABI bounds refusals; 2 positive public consumers, 6 forbidden cross-boundary paths rejected.')
if __name__=='__main__':main()
