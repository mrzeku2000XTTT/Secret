#!/usr/bin/env python3
# Public synthetic canonical shape only; no real or fixture key derivation.
import hashlib,struct,json
from pathlib import Path
b=b'SECFRE03'+bytes([99])*16+bytes([2])*16+bytes([3])*32+struct.pack('<Q',2)+bytes([4])*32+bytes([5])*32+struct.pack('<QQ',100,160)
assert len(b)==160
v={'scope':'public canonical synthetic shape, not a verified signature','body_length':len(b),'wire_length':224,'commitment':hashlib.sha256(b'SECRET-IVY003-REGISTRY-FRESHNESS-V1'+struct.pack('<Q',len(b))+b).hexdigest(),'wire_sha256':hashlib.sha256(b+bytes([6])*64).hexdigest(),'sha256_oracle':'Python hashlib + struct, independent canonical encoding'}
p=Path(__file__).resolve().parent/'ORACLE.json';assert v==json.loads(p.read_text())
print('Public canonical independent freshness vectors match.')

