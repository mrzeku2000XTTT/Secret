#!/usr/bin/env python3
"""Independent public (no keys) canonical observation serialization vector."""
import hashlib,struct
u=lambda x,n:bytes([x])*n
b=(b'SECRET-SRL2-RECEIVER-ACK-REVIEW-V1'+bytes([1])+u(7,32)+struct.pack('<QH',5,9)
   +u(91,16)+u(2,32)+u(3,32)+u(1,16)+u(2,16)+u(4,32)+u(5,32)+struct.pack('<QQ',1,2)
   +u(3,16)+u(4,16)+u(0,16)+struct.pack('<QBQ',7,1,200)+u(8,32)+struct.pack('<Q',3)
   +u(9,32)+u(10,32)+u(11,32)+struct.pack('<Q',210))
h=hashlib.sha256(b).hexdigest()
assert len(b)==478 and h=='4ff63a053dfa25d748b7c8401c22860a7edc19355d887e560ac37d256c13811b'
print('Canonical vector: 478 bytes, SHA256 '+h)

