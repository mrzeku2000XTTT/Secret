#!/usr/bin/env python3
"""Foreign package cannot manufacture authority or promote replay/lab tokens."""
import json,subprocess
from pathlib import Path
H=Path(__file__).resolve().parent;S=H/'test-stage';P=S/'privacy';P.mkdir(exist_ok=True)
W=S/'workspace.blood';original=W.read_text();W.write_text(original.replace('"identity"]','"identity","privacy"]'))
(P/'package.blood').write_text('Package{name:"identity_privacy",src:".",caps:[],deps:[Dep{name:"secret_identity",allow_ffi:true},Dep{name:"secret_wire"},Dep{name:"secret_crypto",allow_ffi:true},Dep{name:"secret_clock",allow_ffi:true}]}\n')
cases={
 'forge_authority':'pub fn bad()->secret.identity.Authority{secret.identity.Authority{workspace:[],admin:[]}}',
 'forge_registry':'pub fn bad(a:secret.identity.Authority)->secret.identity.Registry{secret.identity.Registry{authority:a.clone(),history:[]}}',
 'forge_live':'pub fn bad(e:secret.identity.Evidence)->secret.identity.LiveAuthorization{secret.identity.LiveAuthorization{evidence:e.clone(),runtime:true}}',
 'forge_replay':'pub fn bad(e:secret.identity.Evidence)->secret.identity.ReplayAuthorization{secret.identity.ReplayAuthorization{evidence:e.clone()}}',
 'lab_as_runtime':'pub fn bad(r:secret.identity.Registry,p:secret.wire.Envelope,a:secret.crypto.Authenticated,t:secret.clock.LabTick)->bool{secret.identity.authorize_runtime(r,[],p,a,t).is_ok()}',
 'replay_as_live':'pub fn bad(r:secret.identity.Registry,p:secret.wire.Envelope,a:secret.identity.ReplayAuthorization,t:secret.clock.LabTick)->bool{secret.identity.match_live_lab(r,a,[],p,t)}',
 'raw_bool_as_auth':'pub fn bad(r:secret.identity.Registry,p:secret.wire.Envelope,t:secret.clock.LabTick)->bool{secret.identity.authorize_lab(r,[],p,true,t).is_ok()}'
}
logs=[];rc={}
try:
 for name,src in cases.items():
  (P/'control.blood').write_text('namespace identity.privacy\n'+src+'\n')
  p=subprocess.run(['blood','check'],cwd=S,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
  want='privacy_violation' if name.startswith('forge_') else 'type_mismatch'
  assert p.returncode!=0 and want in p.stdout,(name,p.stdout)
  logs.extend([name+' EXIT '+str(p.returncode),p.stdout]);rc[name]=dict(refused=True,reason=want)
finally:
 W.write_text(original)
 (P/'control.blood').unlink();(P/'package.blood').unlink();P.rmdir()
(H/'privacy.log').write_text('\n'.join(logs))
(H/'privacy.json').write_text(json.dumps(rc,indent=2,sort_keys=True)+'\n')
print('Foreign compile controls refused',len(rc),'/',len(cases))
