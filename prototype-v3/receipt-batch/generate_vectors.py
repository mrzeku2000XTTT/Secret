"""Deterministic synthetic independent SHA-256 receipt batches; no signatures or real private data."""
import hashlib, json, pathlib
H=lambda b:hashlib.sha256(b).digest()
domain=H(b"synthetic-secret-batch-domain-v1")
def fixture(i):
 return (H(f"commit:{i}".encode()),H(f"signature-a:{i}".encode())+H(f"signature-b:{i}".encode()),H(f"salt:{i}".encode()))
def leaf(x):return H(b"SECRET_BATCH_LEAF_V1"+domain+b"".join(x))
def pair(a,b):return H(b"SECRET_BATCH_NODE_V1"+a+b)
def build(n):
 xs=[leaf(fixture(i)) for i in range(n)]
 while len(xs)>1:xs=[pair(xs[i],xs[i+1]) if i+1<len(xs) else xs[i] for i in range(0,len(xs),2)]
 return H(b"SECRET_BATCH_ROOT_V1"+domain+n.to_bytes(8,"little")+xs[0])
ns=(1,2,3,9,100,1000,1024)
cases=[(n,build(n).hex()) for n in ns]
def proof(n,index):
 xs=[leaf(fixture(i)) for i in range(n)]
 siblings=[]
 while len(xs)>1:
  if index%2:siblings.append(xs[index-1])
  elif index+1<len(xs):siblings.append(xs[index+1])
  index//=2
  xs=[pair(xs[i],xs[i+1]) if i+1<len(xs) else xs[i] for i in range(0,len(xs),2)]
 return siblings
proofs={str(n):[p.hex() for p in proof(n,n-1)] for n in ns}
pathlib.Path('VECTORS.json').write_text(json.dumps({'scope':'synthetic hash commitment only','domain':domain.hex(),'roots':cases,'last_index_proofs':proofs},indent=2)+'\n')
out=['namespace secret.receipts','priv fn golden(n:u64)->[u8;32]{match n{']
for n,h in cases:out.append(f' {n}=>[{",".join(str(x) for x in bytes.fromhex(h))}],')
out.append(' _=>[0u8;32]}}')
out.append('priv fn golden_siblings(n:u64)->Vec<[u8;32]>{match n{')
for n in ns:
 values=['['+','.join(str(x) for x in s)+']' for s in proof(n,n-1)]
 out.append(f' {n}=>[{",".join(values)}],')
out.append(' _=>[]}}')
pathlib.Path('gold.blood').write_text('\n'.join(out)+'\n')
