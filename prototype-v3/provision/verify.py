#!/usr/bin/env python3
"""Native provision tests + independent private ephemeral comparator.
Never record private seed, pair material, generated public keys, ciphertext,
private object hashes, or any private temporary path in the output receipt.
"""
import ctypes,hashlib,json,os,pathlib,shutil,stat,struct,subprocess,tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
H=pathlib.Path(__file__).resolve().parent;R=H.parent
S=lambda b:hashlib.sha256(b).digest()
def u16(b,p):return struct.unpack_from('<H',b,p)[0]
def u64(b,p):return struct.unpack_from('<Q',b,p)[0]
def key(seed):return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
def admin(raw):
    assert len(raw)==120 and raw[:8]==b'SECADM03' and S(raw[:-32])==raw[-32:]
    w=raw[8:24];pk=raw[24:56];seed=raw[56:88];assert key(seed)==pk
    return w,pk,seed
def endpoint(raw):
    assert raw[:8]==b'SECPRV03' and S(raw[:-32])==raw[-32:]
    n=raw[136];k=u16(raw,137);assert 1<=n<=64 and k<=128 and len(raw)==139+32*n+176*k+32
    hist=[raw[139+32*i:171+32*i]for i in range(n)]
    seed=raw[104:136];assert key(seed)==hist[-1] and len(set(hist))==n
    w=raw[8:24];local=raw[24:40];adminpk=raw[40:72];genesis=raw[72:104];assert adminpk not in hist
    pairs={};last=None
    for i in range(k):
        p=139+32*n+176*i;s=raw[p:p+16];r=raw[p+16:p+32];sg=u64(raw,p+32);rg=u64(raw,p+40)
        spk=raw[p+48:p+80];rpk=raw[p+80:p+112];secret=raw[p+112:p+144];digest=raw[p+144:p+176]
        assert digest==S(b'SECRET-IVY-001-PAIR-BIND-V1'+secret) and spk!=rpk and s!=r
        if local==s:assert 1<=sg<=n and hist[sg-1]==spk
        elif local==r:assert 1<=rg<=n and hist[rg-1]==rpk
        else:raise AssertionError('nonlocal direction in endpoint')
        coord=(s,r,sg,rg);assert last is None or last<coord;last=coord
        pairs[coord]=(spk,rpk,secret,digest)
    assert len({x[3]for x in pairs.values()})==len(pairs)
    return {'workspace':w,'member':local,'admin':adminpk,'genesis':genesis,'history':hist,'seed':seed,'pairs':pairs}
def sodium():
    lib=ctypes.CDLL('/lib/x86_64-linux-gnu/libsodium.so.23')
    lib.sodium_version_string.restype=ctypes.c_char_p
    assert lib.sodium_version_string()==b'1.0.18' and lib.sodium_init()>=0
    f=lib.crypto_aead_xchacha20poly1305_ietf_decrypt
    f.restype=ctypes.c_int
    f.argtypes=[ctypes.c_void_p,ctypes.POINTER(ctypes.c_ulonglong),ctypes.c_void_p,ctypes.c_void_p,ctypes.c_ulonglong,ctypes.c_void_p,ctypes.c_ulonglong,ctypes.c_void_p,ctypes.c_void_p]
    return f
def verify_wire(raw,expected_pair,plain,dec):
    spk,rpk,secret,digest=expected_pair
    assert len(raw)>=232 and raw[:8]==b'SECRETV1' and raw[8:12]==bytes([1,1,1,0])
    aad=raw[:152];nonce=raw[124:148];n=struct.unpack_from('<I',raw,148)[0]
    assert len(raw)==152+n+16+64 and any(nonce)
    cipher=raw[152:-64];sig=raw[-64:]
    msg=b'SECRET-IVY-001-AEAD-SIG-V1'+nonce+struct.pack('<Q',len(aad))+aad+struct.pack('<Q',len(cipher))+cipher
    Ed25519PublicKey.from_public_bytes(spk).verify(sig,msg)
    output=ctypes.create_string_buffer(n);actual=ctypes.c_ulonglong()
    assert dec(output,ctypes.byref(actual),None,cipher,len(cipher),aad,len(aad),nonce,secret)==0
    assert actual.value==len(plain) and bytes(output)==plain
    assert digest==S(b'SECRET-IVY-001-PAIR-BIND-V1'+secret)
def reference(p):
    assert stat.S_IMODE(p.stat().st_mode)==0o700
    files={f.name:f for f in p.iterdir()}
    expected={'admin.bin','sender.bin','recipient.bin','worker.bin','sender-rotated.bin','recipient-rekeyed.bin','forward.bin','reverse.bin','rotated.bin','admin-sig.bin','old-sig.bin','new-sig.bin'}
    assert set(files)==expected
    assert all(f.is_file() and not f.is_symlink()and stat.S_IMODE(f.stat().st_mode)==0o600 for f in files.values())
    b={name:f.read_bytes()for name,f in files.items()}
    w,adminpk,adminseed=admin(b['admin.bin'])
    a,rb,o,n,rn=[endpoint(b[x])for x in ['sender.bin','recipient.bin','worker.bin','sender-rotated.bin','recipient-rekeyed.bin']]
    ids=[bytes([k])*16 for k in [1,2,3]];commit=bytes([17])*32
    assert a['member']==n['member']==ids[0] and rb['member']==rn['member']==ids[1] and o['member']==ids[2]
    assert all(x['workspace']==w and x['admin']==adminpk and x['genesis']==commit for x in [a,rb,o,n,rn])
    all_pub=[adminpk,a['history'][0],rb['history'][0],o['history'][0],n['history'][-1]]
    assert len(set(all_pub))==5 and len({adminseed,a['seed'],rb['seed'],o['seed'],n['seed']})==5
    assert a['seed']!=n['seed'] and n['history']==a['history']+[n['history'][-1]]
    assert rn['history']==rb['history'] and rn['seed']==rb['seed']
    assert a['pairs']==rb['pairs'] and len(a['pairs'])==2 and not o['pairs']
    assert n['pairs']==rn['pairs'] and len(n['pairs'])==3
    forward=(ids[0],ids[1],1,1);reverse=(ids[1],ids[0],1,1);fresh=(ids[0],ids[1],2,1)
    assert set(a['pairs'])=={forward,reverse} and set(n['pairs'])=={forward,reverse,fresh}
    for old in a['pairs']:assert n['pairs'][old]==a['pairs'][old]
    assert len({x[2]for x in n['pairs'].values()})==3 and len({x[3]for x in n['pairs'].values()})==3
    assert adminseed not in b['sender.bin'] and adminseed not in b['recipient.bin'] and adminseed not in b['worker.bin']
    assert a['seed'] not in b['sender-rotated.bin']
    assert all(x[2] not in b['worker.bin'] for x in n['pairs'].values())
    dec=sodium()
    for filename,coord,plain in [('forward.bin',forward,b'synthetic-provision-reference-forward'),('reverse.bin',reverse,b'synthetic-provision-reference-reverse'),('rotated.bin',fresh,b'synthetic-provision-reference-rotated')]:
        raw=b[filename];assert raw[12:28]==w and raw[60:76]==coord[0] and raw[76:92]==coord[1]
        verify_wire(raw,n['pairs'][coord],plain,dec)
    sigmsg=b'SECRET-IVY-001-RECEIPT-V1'+struct.pack('<Q',32)+commit
    for fn,pk in [('admin-sig.bin',adminpk),('old-sig.bin',a['history'][0]),('new-sig.bin',n['history'][-1])]:
        Ed25519PublicKey.from_public_bytes(pk).verify(b[fn],sigmsg)
    return {'private_files_mode0600':len(b),'private_root_mode0700':True,'distinct_independently_derived_public_keys':len(all_pub),'distinct_directional_secrets':3,'independent_ed25519_wire_signatures':3,'direct_libsodium_xchacha_decryptions':3,'independent_receipt_commitment_signatures':3,'worker_contains_no_pair_secret':True,'rotated_image_excludes_old_signing_seed':True,'admin_secret_excluded_from_endpoint_images':True,'pair_distribution_exact':True}
def main():
    os.environ.update(BLOOD_OFFLINE='1',BLOOD_TOOLCHAIN_AUTO='0',BLOOD_NO_VERDICT_CACHE='1')
    old_umask=os.umask(0o077);runs=[];pins={}
    try:
        with tempfile.TemporaryDirectory(prefix='secret-provision-reference-')as tmp:
            w=pathlib.Path(tmp);w.chmod(0o700)
            for name,base,files in [('provision',H,['provision.blood','package.blood','tests.blood']),('crypto',R/'crypto',['crypto.blood','package.blood','sodium_bridge.c']),('wire',R/'envelope/wire',['wire.blood','package.blood'])]:
                d=w/name;d.mkdir(mode=0o700)
                for n in files:
                    raw=(base/n).read_bytes();pins[f'{name}/{n}']=S(raw).hex();(d/n).write_bytes(raw)
            # Only ephemeral test stage has the filesystem capture capability.
            d=w/'provision';p=d/'package.blood';p.write_text(p.read_text().replace('caps:[],','caps:[],test_caps:[.Fs],'))
            (d/'capture_tests.blood').write_bytes((H/'capture_tests.blood.source').read_bytes())
            (w/'workspace.blood').write_text('Workspace{members:["provision","crypto","wire"],toolchain:"0.0.22"}\n')
            (w/'private').mkdir(mode=0o700)
            for args in [['blood','check','provision'],['blood','lint','provision'],['blood','test','provision','--engine','vm','--timeout','120'],['blood','test','provision','--engine','native','--timeout','120']]:
                proc=subprocess.run(args,cwd=w,capture_output=True,text=True)
                log=proc.stdout+proc.stderr
                if 'vm'in args:assert proc.returncode==2 and 'refused=8' in log,('VM provider path refused',proc.returncode)
                else:assert proc.returncode==0,('native verifier stage failed',args,proc.returncode)
                runs.append({'command':args,'returncode':proc.returncode,'summary':log.replace(str(w),'<fixture>')})
            proof=reference(w/'private')
            # Test-only artifacts containing synthetic secrets are removed
            # before any compiler privacy control or evidence serialization.
            shutil.rmtree(w/'private')
            d=w/'rogue';d.mkdir();(d/'package.blood').write_text('Package{name:"rogue",src:".",caps:[],deps:[Dep{name:"secret_provision",allow_ffi:true}]}\n')
            (w/'workspace.blood').write_text('Workspace{members:["provision","crypto","wire","rogue"],toolchain:"0.0.22"}\n')
            negatives=[
                ('seed getter','pub fn forge(p:secret.provision.EndpointProvision)->Vec<u8>{p.seed}'),
                ('pair secret getter','pub fn forge(p:secret.provision.PairSecret)->Vec<u8>{p.key}'),
                ('admin seed getter','pub fn forge(p:secret.provision.AdminProvision)->Vec<u8>{p.seed}'),
                ('anchor constructor','pub fn forge()->secret.provision.EndpointAnchor{secret.provision.EndpointAnchor{workspace:[],admin:[],genesis:[],member:[]}}'),
            ]
            for label,frag in negatives:
                (d/'rogue.blood').write_text('namespace rogue\n'+frag+'\n')
                proc=subprocess.run(['blood','check','rogue'],cwd=w,text=True,capture_output=True);log=proc.stdout+proc.stderr
                assert proc.returncode!=0 and any(x in log.lower()for x in ['privacy_violation','sealed_field_read','private','not visible','priv field','unbound_field']), (label,proc.returncode,log)
                runs.append({'command':['blood','check','rogue'],'case':label,'returncode':proc.returncode,'summary':log.replace(str(w),'<fixture>')})
    finally:os.umask(old_umask)
    report={'source_pins':pins,'capture_fixture_source_sha256':S((H/'capture_tests.blood.source').read_bytes()).hex(),'runs':runs,'independent_reference':proof,'private_capture_deleted_before_reporting':True,'actual_keys_or_images_or_key_hashes_published':False,'network':False,'production_authority':False}
    (H/'ACTUAL.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print('Native 8 passed; VM 8 host-effect refusals; independent reference checked three encrypted wires, three commitment signatures, and all twelve private temporary file permissions; four external privacy attempts refused.')
if __name__=='__main__':main()
