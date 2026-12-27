# Separate extra fixture: exact same previously permitted PR6 synthetic role
# setup/native owner, independent fresh roster of eight slots. This extends
# rather than replaces the original 118-group PR13/PR15 QA above.
capacity_counts_before=dict(counts)
capacity_batch_before=dict(batch_counts)
capacity_selected_before=dict(selected_counts)
capacity_labels_before=len(labels)
capacity_outputs_before=len(outputs)
capacity_private=[]
capacity_batch_outputs=[]
capacity_success_sizes=[]
hc=ScopedFixture(a.outer,mode='runtime',v3_path=a.fixture,v3_pin='86e24ca2dcb55485bb5f3480cee07b7d42992e91d7260d1a22abdb942fa02eae')
try:
    ce=hc.roles['recipient']; cr=hc.member('recipient')
    ca=(ce/'endpoint.anchor').read_bytes()
    cs=H(b'private synthetic capacity receipt roster');cy=91
    cv=hc.a['history'][-1]['revision'];cpin=hc.a['history'][-1]['pin']
    croot=nr('secret-ivy004-receipt-multi-capacity-')
    cslots=[1,7,22,63,128,511,1001,1024]
    cbodies=[]
    cowner_roots=[]
    def capacity_wire():
        material=payload(1,scopes=3,title='Synthetic capacity receipt',brief='Synthetic '+secrets.token_hex(12))
        cbodies.append(material)
        z=subprocess.run([str(a.sealer),str(hc.roles['sender']),cr.hex(),secrets.token_bytes(16).hex(),secrets.token_bytes(16).hex(),'00'*16,'1',str(int(time.time())+180),material.hex()],capture_output=True,timeout=10,env=ENV);counts['sealer']+=1
        assert z.returncode==0 and not z.stderr
        return bytes.fromhex(z.stdout.decode().strip())
    cwires={slot:capacity_wire() for slot in cslots}
    assert len(set(map(H,cwires.values())))==8
    croster=b''.join(struct.pack('<H',s)+H(cwires[s])for s in cslots)
    call('multi','init',croot,ce,cs,cy,croster)
    canonical_croster_body=b'SRAMRC02'+ca+cs+le(cy)+bytes([8])+croster
    canonical_croster=canonical_croster_body+H(canonical_croster_body)
    c_roster_pin=H(canonical_croster)
    check((croot/'transport.roster').read_bytes()==canonical_croster and not (croot/'transport.inbox').exists(),
      'capacity exact independently configured full eight-slot roster, no manufactured ledger')
    def capacity_material(n,seed=61):
        assert 1<=n<=9 and 1<=seed<=246
        return b''.join(bytes([seed+i])*32 for i in range(n+1))
    def capacity_snapshot():
        # Per-call observation must preserve actual native inbox, configured
        # recipient, other provisioned roles and every detached owner root.
        return inv(croot),hc.snapshot(),tuple(inv(p)for p in cowner_roots)
    def cap_deny(label,selection,material=None,rp=c_roster_pin):
        material=capacity_material(1) if material is None else material
        before=capacity_snapshot()
        call('query','selected-transport-batch',croot,ce,cs,cy,cv,cpin,rp,selection,data=material,ok=False)
        assert capacity_snapshot()==before
        check(True,'capacity '+label)
    def cap_positive(label,selection,material=None,expected_root=None,different_from=None):
        material=capacity_material(len(selection)) if material is None else material
        before=capacity_snapshot()
        j=call('query','selected-transport-batch',croot,ce,cs,cy,cv,cpin,c_roster_pin,','.join(map(str,selection)),data=material)
        assert capacity_snapshot()==before
        expected,markers=independent_retained_batch_expected(croot,cs,cy,ca,hc.a['history_wire'],c_roster_pin,selection,material)
        assert outputs[-1]==expected and j['count']==len(selection)
        assert j['historicalReceiptSignaturesVerified']==len(selection) and j['membershipProofsVerified']==len(selection)
        assert not j['currentAuthority'] and not j['anchorConfirmed'] and not j['taskAuthority'] and not j['remoteService']
        if expected_root is not None:assert j['root']==expected_root
        if different_from is not None:assert j['root']!=different_from
        capacity_private.extend(markers);capacity_batch_outputs.append(outputs[-1])
        capacity_success_sizes.append(len(selection))
        check(True,'capacity '+label)
        return j['root']
    cap_deny('empty eight-slot configured roster does not fabricate receipt','1')
    committed=[]
    for slot in cslots:
        # Exact old local detached owner, genuine owner challenge/ticket and
        # native recipient signature; no user credential or fabricated proof.
        co=nr('secret-ivy003-authack-capacity-');cowner_roots.append(co)
        w=cwires[slot]
        call('control','init',co,ca,hc.a['history_wire'],cv,cpin,cs,cy,slot,w)
        info=json.loads(call('control','issue',co));ch=bytes.fromhex(info['challenge'])
        ticket=hc.freshness('recipient',ch)
        offer=call('owner','offer',co)
        response=call('multi','commit',croot,ce,ticket,data=offer)
        answer=json.loads(call('owner','accept',co,data=response))
        assert answer['duplicate']is False
        committed.append(slot)
        _,rowmap=disk_rows(croot)
        assert sorted(rowmap)==committed
        actual_witness=original_retained_witness(rowmap[slot],slot,cs,cy,croot,ca,hc.a['history_wire'])
        assert actual_witness[3]==w and H(w)==H(cwires[slot])
        capacity_private.extend(actual_witness)
        check(True,'capacity genuine committed receipt number '+str(len(committed))+' original signature verifies')
        if len(committed)==3:
            root3=cap_positive('actual three committed witnesses with odd tree promotion and all memberships',committed)
            cap_deny('mixed first three and uncommitted fourth refuses whole batch',','.join(map(str,cslots[:4])),capacity_material(4))
    assert committed==cslots
    root8=cap_positive('actual maximum eight committed witnesses exact independent root and eight memberships',cslots)
    cap_positive('same selected first three historical root after five additional unrelated commits',cslots[:3],expected_root=root3)
    cap_positive('noncontiguous odd five selected committed signatures and memberships',[cslots[i]for i in (0,2,3,6,7)])
    cap_positive('odd seven selected signatures and independently promoted path',cslots[1:])
    cap_positive('maximum eight alternate private test nonce and salts independently change root',cslots,capacity_material(8,101),different_from=root8)
    before=capacity_snapshot()
    legacy=call('query','inventory',croot,ce,cs,cy,cv,cpin)
    assert verify_result(legacy,croot,cs,cy,cv,cpin,cwires)['committedSlots']==8 and capacity_snapshot()==before
    check(True,'capacity legacy full roster query still exact and read-only for eight committed native rows')
    before=capacity_snapshot();t0=int(time.time())
    summary=call('query','selected-summary',croot,ce,cs,cy,cv,cpin,c_roster_pin,','.join(map(str,cslots)))
    t1=int(time.time())
    assert t0<=t1<=t0+5 and capacity_snapshot()==before
    assert summary['historicallyVerifiedSelectedSlots']==8 and outputs[-1]in {selected_expected(croot,cs,cv,cpin,cslots,False,t)for t in range(t0,t1+1)}
    check(True,'capacity selected metadata compatibility exact snapshot for all eight explicit slots')
    cap_deny('nine valid distinct slot numbers exceeds full capacity',','.join(map(str,[*cslots[:-1],1023,cslots[-1]])),capacity_material(9))
    cap_deny('maximum size duplicate selection refused',','.join(map(str,[*cslots[:-1],cslots[-2]])),capacity_material(8))
    cap_deny('maximum size descending selection refused',','.join(map(str,reversed(cslots))),capacity_material(8))
    cap_deny('maximum size wrong independently configured roster pin refused',','.join(map(str,cslots)),capacity_material(8),rp=H(b'unrelated capacity roster'))
    cap_deny('maximum size short private frame refused',','.join(map(str,cslots)),capacity_material(8)[:-1])
    cap_deny('maximum size trailing private frame refused',','.join(map(str,cslots)),capacity_material(8)+b'x')
    valid=capacity_material(8)
    cap_deny('maximum size duplicate last salt refused',','.join(map(str,cslots)),valid[:-32]+valid[-64:-32])
    cap_deny('maximum size last salt aliases private nonce refused',','.join(map(str,cslots)),valid[:-32]+valid[:32])
    # Damage only the test-generated eighth row, keep exact original raw bytes
    # for restoration. Recalculate unkeyed proof, row and ledger checksums;
    # a three-slot preview must still reject the hidden eighth signature.
    raw8,rows8=disk_rows(croot)
    assert sorted(rows8)==cslots and raw8 is not None
    off=129
    for slot in cslots:
        row_slot,row_n=struct.unpack('<HI',raw8[off:off+6]);off+=6
        assert row_slot==slot and raw8[off:off+row_n]==rows8[slot]
        if slot==cslots[-1]:break
        off+=row_n
    row=rows8[cslots[-1]];n=num(row,128,4)
    original_proof=row[132+n:-32];assert len(original_proof)==328
    bad_proof=bytearray(original_proof);bad_proof[232]^=1
    bad_proof=bytes(bad_proof[:-32])+H(bytes(bad_proof[:-32]))
    changed=row[:132+n]+bad_proof;changed+=H(changed)
    altered=raw8[:off]+changed;altered+=H(altered)
    assert off+len(changed)==len(raw8)-32 and len(altered)==len(raw8)
    ledger=croot/'transport.inbox';assert ledger.read_bytes()==raw8
    ledger.write_bytes(altered)
    try:
        cap_deny('hidden eighth recipient signature damage blocks unrelated first three selection',','.join(map(str,cslots[:3])),capacity_material(3))
    finally:
        # Only restore exact bytes of this new isolated synthetic test file.
        ledger.write_bytes(raw8)
    assert ledger.read_bytes()==raw8
    cap_positive('all eight recover exact pre-damage commitment after test-only restoration',cslots,expected_root=root8)
    assert sorted(disk_rows(croot)[1])==cslots
    for row in rows8.values():
        n=num(row,128,4);p0=row[132+n:-32]
        capacity_private.extend([row,p0,p0[8:232],p0[232:296]])
    for w in cwires.values():
        capacity_private.extend([w,w[12:28],w[28:44],w[44:60],w[60:76],w[76:92],w[124:148],w[152:-64],w[-64:]])
    generic_private=[*cbodies,*hc.private_markers(),*capacity_private]
    # The aggregate-only batch outputs must exclude every exact private
    # witness/commitment, salt, nonce, domain, proof leaf/sibling and marker;
    # legacy metadata intentionally retains its prior public hashes, so scan
    # raw fixture data separately there without rewriting its schema.
    assert all(v not in out and v.hex().encode()not in out for out in capacity_batch_outputs for v in generic_private if len(v)>=16)
    assert all(not any(k in out for k in (b'proofSha256',b'wireSha256',b'ledgerSha256',b'rosterSha256',b'signature',b'salt',b'nonce',b'slot',b'siblings',b'workspaceId',b'taskId'))for out in capacity_batch_outputs)
    check(True,'capacity exact aggregate-only successful outputs contain no private signature/proof/salt/nonce/domain or slot marker')
finally:
    hc.close()
capacity_stats=dict(assertionGroups=len(labels)-capacity_labels_before,
    processCounts={k:counts[k]-capacity_counts_before[k]for k in counts},
    batchNativeQueryCounts={k:batch_counts[k]-capacity_batch_before[k]for k in batch_counts},
    selectedNativeQueryCounts={k:selected_counts[k]-capacity_selected_before[k]for k in selected_counts},
    successfulNativeQueries=len(outputs)-capacity_outputs_before,
    committedReceiptCount=8,successfulBatchSelectionSizes=capacity_success_sizes,
    historicalSignatureAndMembershipOracle=True,aggregateOnlyPrivateOutputVerified=True,
    newFixtureLocalSyntheticOnly=True,currentAuthority=False,anchorConfirmed=False)
