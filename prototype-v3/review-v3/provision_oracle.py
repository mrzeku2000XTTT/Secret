#!/usr/bin/env python3
"""Independent byte parser for **synthetic-only** native v3 credentials.
Return secret fields only inside this Python process for protocol oracle.
Never serialize them, print them, or use a real provision file.
"""
from support import S,H,U,ZERO32,receipt_input
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
N=lambda b,o,n=8:int.from_bytes(b[o:o+n],'little')
def pk_of(seed):
    assert len(seed)==32 and any(seed)
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)

def provision(raw):
    assert 203<=len(raw)<=32768 and raw[:8]==b'SECPRV03'
    assert S(raw[:-32])==raw[-32:]
    w,i,a,g,s=raw[8:24],raw[24:40],raw[40:72],raw[72:104],raw[104:136]
    n,k=N(raw,136,1),N(raw,137,2)
    assert all(map(any,(w,i,a,g,s))) and 1<=n<=64 and k<=128
    assert len(raw)==139+n*32+k*176+32
    p=139;hist=[raw[p+j*32:p+j*32+32] for j in range(n)];p+=n*32
    assert len(set(hist))==n and all(map(any,hist)) and a not in hist and pk_of(s)==hist[-1]
    pairs={};pairpub={};digests=set()
    for _ in range(k):
        sender,recipient=raw[p:p+16],raw[p+16:p+32]
        sg,rg=N(raw,p+32),N(raw,p+40)
        spk,rpk=raw[p+48:p+80],raw[p+80:p+112]
        key,d=raw[p+112:p+144],raw[p+144:p+176];p+=176
        coordinate=(sender,recipient,sg,rg)
        assert sender!=recipient and i in (sender,recipient) and all(map(any,(sender,recipient,spk,rpk,key,d))) and spk!=rpk
        assert 1<=sg<=64 and 1<=rg<=64 and (sg if i==sender else rg)<=n
        assert coordinate not in pairs and d not in digests
        assert d==S(b'SECRET-IVY-001-PAIR-BIND-V1'+key)
        if pairs:assert next(reversed(pairs))<coordinate
        assert (spk==hist[sg-1]) if i==sender else (rpk==hist[rg-1])
        pairs[coordinate]=(key,d);pairpub[coordinate]=(spk,rpk);digests.add(d)
    assert p==len(raw)-32
    return {'workspace':w,'member':i,'admin':a,'genesis':g,'seed':s,'public':hist,'pairs':pairs,'pairPublic':pairpub}

def admin(raw):
    assert len(raw)==120 and raw[:8]==b'SECADM03' and S(raw[:88])==raw[88:]
    w,p,s=raw[8:24],raw[24:56],raw[56:88]
    assert all(map(any,(w,p,s))) and pk_of(s)==p
    return {'workspace':w,'public':p,'seed':s}

def history(raw,public,workspace,genesis):
    assert 10<=len(raw)<=222000 and raw[:8]==b'SECRGV03' and raw[9]==0 and 1<=raw[8]<=64
    pos=10;prev=ZERO32;rows=[]
    for rev in range(1,raw[8]+1):
        size=N(raw,pos,4);pos+=4
        d,sig=raw[pos:pos+size],raw[pos+size:pos+size+64];pos+=size+64
        assert 66<=size<=3394 and d[:8]==b'SECIDV02'
        assert d[8:24]==workspace and N(d,24)==rev and d[32:64]==prev
        m,k=d[64],d[65];assert m>0 and size==66+m*58+k*80
        pin=S(b'SECRET-IVY002-ADMIN-REGISTRY-V1'+U(size)+d)
        Ed25519PublicKey.from_public_bytes(public).verify(sig,receipt_input(pin))
        if rev==1:assert pin==genesis
        at=66;members={};pairs={};seenkeys=set();seendigests=set()
        for _ in range(m):
            i,pk=d[at:at+16],d[at+16:at+48];g=N(d,at+48);sc,rv=d[at+56:at+58];at+=58
            assert any(i) and any(pk) and pk!=public and 1<=g<=64 and sc<=3 and rv in (0,1) and bool(rv)==(sc==0)
            assert i not in members and pk not in seenkeys and (not members or next(reversed(members))<i)
            members[i]=(pk,g,sc,bool(rv));seenkeys.add(pk)
        for _ in range(k):
            a,b=d[at:at+16],d[at+16:at+32];ag,bg=N(d,at+32),N(d,at+40);keypin=d[at+48:at+80];at+=80
            coord=(a,b);assert a!=b and a in members and b in members and coord not in pairs and any(keypin)
            assert not members[a][-1] and not members[b][-1] and members[a][1]==ag and members[b][1]==bg
            assert keypin not in seendigests and (not pairs or next(reversed(pairs))<coord)
            pairs[coord]=(ag,bg,keypin);seendigests.add(keypin)
        assert at==size
        rows.append({'revision':rev,'pin':pin,'members':members,'pairs':pairs})
        prev=pin
    assert pos==len(raw)
    return rows

def freshness(raw,public,workspace,member,genesis,pin,revision,challenge,now):
    assert len(raw)==224 and raw[:8]==b'SECFRE03'
    assert raw[8:24]==workspace and raw[24:40]==member and raw[40:72]==genesis
    assert N(raw,72)==revision and raw[80:112]==pin and raw[112:144]==challenge
    assert any(challenge);a,b=N(raw,144),N(raw,152)
    assert 0<a<=now<b and 0<b-a<=60
    commitment=S(b'SECRET-IVY003-REGISTRY-FRESHNESS-V1'+U(160)+raw[:160])
    Ed25519PublicKey.from_public_bytes(public).verify(raw[160:],receipt_input(commitment))
    return {'pin':S(raw),'member':member,'revision':revision,'issued':a,'expiry':b,'challenge':challenge}

def partition(private,admin_public,genesis):
    """Exactly three unique independent current identities; only involved
    endpoint roots may have a directional shared key; raw keys aren't logged.
    """
    assert len(private)==3
    ids=[p['member'] for p in private]
    assert len(set(ids))==3 and len({p['seed'] for p in private})==3
    assert all(p['admin']==admin_public and p['genesis']==genesis for p in private)
    assert len({p['workspace'] for p in private})==1
    assert len({p['public'][-1] for p in private})==3
    pairs={}
    for p in private:
        for coord,row in p['pairs'].items():pairs.setdefault(coord,[]).append((p['member'],row,p['pairPublic'][coord]))
    for coord,entries in pairs.items():
        assert len(entries)==2 and {p[0] for p in entries}==set(coord[:2])
        assert entries[0][1]==entries[1][1] and entries[0][2]==entries[1][2]
        a,b=({p['member']:p for p in private}[j]for j in coord[:2])
        assert entries[0][2]==(a['public'][coord[2]-1],b['public'][coord[3]-1])
    all_keys=[entries[0][1][0] for entries in pairs.values()]
    assert len(all_keys)==len(set(all_keys))
    assert not set(all_keys)&{p['seed'] for p in private}
    return {'privateEndpoints':3,'pairDirections':len(pairs),'distinctSigningSeeds':3,'crossEndpointKeyIsolation':True}

def scope_vs_registry(private,history_rows):
    latest=history_rows[-1]
    for p in private:
        member=latest['members'][p['member']]
        if member[-1]:continue
        assert p['public'][-1]==member[0] and len(p['public'])==member[1]
        for coord,z in latest['pairs'].items():
            if p['member'] in coord:
                key=(coord[0],coord[1],z[0],z[1])
                assert p['pairs'][key][1]==z[2]
                assert p['pairPublic'][key]==(latest['members'][coord[0]][0],latest['members'][coord[1]][0])
    return True

def endpoint_state(raw):
    """Exact sealed private v3 endpoint image; no private serialization."""
    assert raw[:8]==b'SECEPS03' and S(raw[:-32])==raw[-32:] and raw[8]in (1,2)
    p=9
    def take(n):
        nonlocal p
        assert n>=0 and p+n<=len(raw)-32
        x=raw[p:p+n];p+=n;return x
    def number(n):return int.from_bytes(take(n),'little')
    def blob(n,max_):k=number(n);assert k<=max_;return take(k)
    prov=provision(blob(4,32768));irev=number(8);ipin=take(32)
    h=blob(4,222000);rrev=number(8);rpin=take(32)
    ticket=blob(2,224);action=number(1);slot=number(1);challenge=blob(1,32);count=number(1)
    assert len(ticket)in(0,224) and len(challenge)in(0,32) and count<=2
    batch=None
    if count:
        domain,root=take(32),take(32);salts=[take(32)for _ in range(count)]
        assert any(domain) and any(root) and all(map(any,salts)) and len(set(salts))==count
        batch={'domain':domain,'root':root,'salts':salts,'count':count}
    j=blob(4,8388608);assert p==len(raw)-32 and j[:8]==b'SECDUR02' and S(j[:-32])==j[-32:]
    assert j[8]==raw[8] and j[12:28]==prov['workspace'] and j[28:44]==prov['member']
    z=N(j,44,2);n=N(j,46,2);at=48+z;entries=[]
    for _ in range(n):
        direct=j[at];ts=N(j,at+1);tp=j[at+9:at+41];length=N(j,at+41,4);at+=45
        assert direct in(1,2) and 232<=length<=32768 and at+length<=len(j)-32
        entries.append(dict(direction=direct,time=ts,registry=tp,raw=j[at:at+length]));at+=length
    assert at==len(j)-32
    if irev:
        rows=history(h,prov['admin'],prov['workspace'],prov['genesis'])
        assert len(rows)==irev and rows[-1]['pin']==ipin
    else:assert not h and not any(ipin);rows=[]
    assert rrev>=irev and (rrev or not any(rpin))
    if ticket:
        assert ticket[:8]==b'SECFRE03' and ticket[8:24]==prov['workspace'] and ticket[24:40]==prov['member'] and ticket[40:72]==prov['genesis']
        assert N(ticket,72)==rrev and ticket[80:112]==rpin
        body=ticket[:160]
        c=S(b'SECRET-IVY003-REGISTRY-FRESHNESS-V1'+U(160)+body)
        Ed25519PublicKey.from_public_bytes(prov['admin']).verify(ticket[160:],receipt_input(c))
    return {'mode':raw[8],'provision':prov,'installedRevision':irev,'installedPin':ipin,
            'history':rows,'requiredRevision':rrev,'requiredPin':rpin,'ticket':ticket,
            'action':action,'slot':slot,'challenge':challenge,'batch':batch,'entries':entries}
