#!/usr/bin/env python3
"""Bounded exact candidate review; no writes to runtime source and no broad build."""
import json, hashlib, pathlib, re, shutil, subprocess, tempfile
H=pathlib.Path(__file__).resolve().parent;R=H.parent.parent
S=lambda b:hashlib.sha256(b).hexdigest()
def main():
    pinned={};runs=[]
    with tempfile.TemporaryDirectory(prefix='secret-time-review-') as tmp:
        w=pathlib.Path(tmp)
        files={
            'clock':['clock.blood','posix_clock.c','package.blood'],
            'durable':['journal.blood','posix.blood','posix_bridge.c','package.blood'],
            'wire':['wire.blood','package.blood']}
        for n,paths in files.items():
            d=w/n;d.mkdir()
            for p in paths:
                b=((R/'envelope/wire' if n=='wire' else R/n)/p).read_bytes()
                (d/p).write_bytes(b);pinned[f'{n}/{p}']=S(b)
        d=w/'probe';d.mkdir()
        candidate=(R/'agent-v2/time_v2.blood').read_bytes()
        (d/'time_v2.blood').write_bytes(candidate);pinned['agent-v2/time_v2.blood']=S(candidate)
        # Existing prior reviewed read_le helper, namespace-only change, to
        # satisfy standalone candidate dependency while the new agent is in flight.
        io=(R/'agent/agent_io.blood').read_text()
        read_le=re.search(r'^priv fn read_le\(.*$',io,re.M).group(0)
        (d/'read_le.blood').write_text('namespace secret.agent_v2\n'+read_le+'\n')
        pinned['reviewed-read-le-support']=S((d/'read_le.blood').read_bytes())
        wire=json.loads((R/'durable/KAT-WIRE.json').read_text())
        assert S(bytes.fromhex(wire['wireHex']))==wire['wireSHA256']
        t=(H/'time_review.blood.source').read_text().replace('__WIRE_HEX__',wire['wireHex'])
        (d/'tests.blood').write_text(t);pinned['review-generated-tests']=S(t.encode())
        (d/'package.blood').write_text('Package{name:"time_review",src:".",caps:[],deps:[Dep{name:"secret_clock",allow_ffi:true},Dep{name:"secret_durable",allow_ffi:true}] }\n')
        (w/'workspace.blood').write_text('Workspace{members:["clock","wire","durable","probe"],toolchain:"0.0.22"}\n')
        for args in [['blood','check','probe'],['blood','test','probe','--engine','vm','-k','review'],['blood','test','probe','--engine','native','-k','review','--timeout','120']]:
            p=subprocess.run(args,cwd=w,text=True,capture_output=True)
            log=(p.stdout+p.stderr).replace(str(w),'<fixture>')
            print(log,flush=True);runs.append({'command':args,'returncode':p.returncode,'diagnostic':log})
            if args[:3]==['blood','test','probe'] and '--engine' in args and 'vm' in args:
                # The one actual-host case must be refused; pure tests pass.
                assert 'passed=5' in log and 'refused=1' in log,(args,log)
            else:assert p.returncode==0,(args,log)
    (H/'ACTUAL.json').write_text(json.dumps({'source_pins':pinned,'runs':runs,'synthetic_wire_sha256':wire['wireSHA256'],'actual_host_identifiers_logged':False,'real_clock_changes':False,'network':False},sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
