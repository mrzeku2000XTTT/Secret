#!/usr/bin/env python3
"""Foreign package type/privacy controls. No external authority from signed bytes alone."""
import json,subprocess,sys
from pathlib import Path
H=Path(__file__).resolve().parent;S=Path(sys.argv[1]);P=S/'privacy';P.mkdir(exist_ok=False)
W=S/'workspace.blood';old=W.read_text();W.write_text(old.replace('"registry"]','"registry","privacy"]'))
(P/'package.blood').write_text('Package{name:"registry_privacy",src:".",caps:[],deps:[Dep{name:"secret_registry_v3",allow_ffi:true},Dep{name:"secret_identity",allow_ffi:true},Dep{name:"secret_wire"},Dep{name:"secret_crypto",allow_ffi:true},Dep{name:"secret_clock",allow_ffi:true},Dep{name:"secret_provision",allow_ffi:true}]}\n')
tests={
 'private_current':('pub fn bad(c:secret.registry_v3.Current)->Vec<u8>{c.pin.clone()}','sealed_field_read'),
 'private_expected':('pub fn bad(e:secret.registry_v3.Expected)->u64{e.at}','sealed_field_read'),
 'private_floor':('pub fn bad(e:secret.registry_v3.ExpectedFloor)->Vec<u8>{e.raw.clone()}','sealed_field_read'),
 'private_history':('pub fn bad(i:secret.registry_v3.Installed)->Vec<Vec<u8>>{i.pins.clone()}','sealed_field_read'),
 'forge_endpoint_anchor':('pub fn bad()->secret.provision.EndpointAnchor{secret.provision.EndpointAnchor{workspace:[],admin:[],genesis:[],member:[]}}','privacy_violation'),
 'historical_floor_as_expected':('pub fn bad(i:secret.registry_v3.Installed,p:secret.provision.EndpointProvision,e:secret.registry_v3.ExpectedFloor,t:secret.clock.LabTick)->bool{secret.registry_v3.qualify_expected_lab(i,p,e,t).is_ok()}','type_mismatch'),
 'expected_as_current':('pub fn bad(i:secret.registry_v3.Installed,e:secret.registry_v3.Expected,p:secret.provision.EndpointProvision,w:secret.wire.Envelope,a:secret.crypto.Authenticated,t:secret.clock.LabTick)->bool{secret.registry_v3.authorize_lab(i,e,p,w,a,t).is_ok()}','type_mismatch'),
 'lab_tick_as_runtime':('pub fn bad(i:secret.registry_v3.Installed,p:secret.provision.EndpointProvision,e:secret.registry_v3.Expected,t:secret.clock.LabTick)->bool{secret.registry_v3.qualify_expected_runtime(i,p,e,t).is_ok()}','type_mismatch'),
 'raw_bool_as_auth':('pub fn bad(i:secret.registry_v3.Installed,c:secret.registry_v3.Current,p:secret.provision.EndpointProvision,w:secret.wire.Envelope,t:secret.clock.LabTick)->bool{secret.registry_v3.authorize_lab(i,c,p,w,true,t).is_ok()}','type_mismatch')
}
logs=[];result={}
try:
 for k,(src,why) in tests.items():
  (P/'control.blood').write_text('namespace registry.privacy\n'+src+'\n')
  c=subprocess.run(['blood','check'],cwd=S,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
  assert c.returncode!=0 and why in c.stdout,(k,c.stdout)
  # Retain only source-relative compiler diagnostics, never external paths.
  result[k]={'refused':True,'reason':why};logs.extend([k+' EXIT '+str(c.returncode),c.stdout])
finally:
 W.write_text(old)
 (P/'control.blood').unlink();(P/'package.blood').unlink();P.rmdir()
(H/'privacy.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
(H/'privacy.log').write_text('\n'.join(logs))
print('Expected foreign compile refusals',len(result),'/',len(tests))

