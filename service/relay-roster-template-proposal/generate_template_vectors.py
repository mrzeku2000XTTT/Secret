#!/usr/bin/env python3
"""Independent public-format structural vector generator, not credential/key
generation. No signatures, random source, filesystem state or runtime test.
All field bytes below are fixed nonsecret test-only repeated octets."""
import hashlib,json,struct
H=lambda data:hashlib.sha256(data).digest()
def vector(name,member,epoch,slots):
    # Deliberately artificial structural bytes, never an enrolled identity.
    core=b'SECANC03'+bytes([17])*16+bytes([34])*32+bytes([51])*32+bytes([member])*16
    anchor=core+H(core)
    scope=bytes([85])*32
    rows=b''.join(struct.pack('<H',slot)+bytes([pin])*32 for slot,pin in slots)
    roster_body=b'SRAMRC02'+anchor+scope+struct.pack('<Q',epoch)+bytes([len(slots)])+rows
    roster=roster_body+H(roster_body)
    assert len(anchor)==136 and len(roster)==185+34*len(slots)+32
    return dict(name=name,structuralOnly=True,anchorFullSha256=H(anchor).hex(),anchorTrailingChecksum=H(core).hex(),
                memberByte=member,epoch=epoch,slotWirePinBytePairs=slots,
                rosterFullSha256=H(roster).hex(),rosterTrailingChecksum=H(roster_body).hex(),rosterBytes=len(roster),slots=len(slots))
vectors=[
    vector('one',68,1,[(1,97)]),
    vector('three_wide_epoch',68,4294967297,[(7,113),(22,114),(1024,115)]),
    vector('eight',68,77,[(1017+i,120+i) for i in range(8)]),
    vector('alternate_structural_anchor_not_authority',69,1,[(1,97)])
]
print(json.dumps(dict(status='INDEPENDENT_EXPECTED_STRUCTURAL_VECTORS_NOT_NATIVE_OUTPUT',vectors=vectors),indent=2,sort_keys=True))
