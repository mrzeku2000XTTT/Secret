#!/usr/bin/env python3
"""A real second process attempts flock directly; no web or real agent state."""
import ctypes as C,tempfile,pathlib,sys,os,subprocess,json,shutil,hashlib
P=pathlib.Path(__file__).resolve().parent
def main():
 lib=C.CDLL(str(P/'lab-posix-test.so'))
 api=lib.secret_durable_open_mode; api.argtypes=[C.c_char_p,C.c_size_t,C.c_int];api.restype=C.c_int
 i,z,b=C.c_int,C.c_size_t,C.c_char_p
 lib.secret_durable_replace.argtypes=[i,b,z,b,z,b,z,i]
 lib.secret_durable_read.argtypes=[i,b,z,C.c_void_p,z]
 lib.secret_durable_exists.argtypes=[i,b,z]
 def op(p,m):b=os.fsencode(p);return api(b,len(b),m)
 def ex(t):return lib.secret_durable_exists(t,b'scope.bin',9)
 def put(t,v):return lib.secret_durable_replace(t,b'scope.bin',9,b'',0,v,len(v),0)
 def conflict(root,shared):
  cmd="""import os,fcntl,sys
f=os.open(sys.argv[1],os.O_RDONLY);mode=fcntl.LOCK_SH if sys.argv[2]=='SH' else fcntl.LOCK_EX
try:fcntl.flock(f,mode|fcntl.LOCK_NB)
except BlockingIOError:sys.exit(3)
"""
  return subprocess.run([sys.executable,'-I','-c',cmd,str(root/'.secret.lock'),'SH'if shared else'EX'],check=False).returncode
 results=[]
 def check(name,v):assert v,name;results.append(name)
 roots=[]
 try:
  for suffix in ('w','e','other'):
   r=pathlib.Path(tempfile.mkdtemp(prefix='secret-ivy004-slotqa-'+suffix+'-',dir='/tmp'));roots.append(r)
   t=op(r,2);assert t>0 and put(t,suffix.encode())==0 and lib.secret_durable_close(t)==0
  w,e,o=roots;check('no endpoint without workspace',op(e,4)<0);wt=op(w,1);check('workspace lock taken',wt>0)
  check('no primary alias',op(w,4)<0);check('no legacy prefix',op('/tmp/secret-ivy003-x',4)<0)
  check('primary busy',op(o,1)<0);et=op(e,4);check('endpoint read lock taken',et>0 and et!=wt)
  check('no third slot',op(o,4)<0);check('cannot close workspace first',lib.secret_durable_close(wt)<0)
  check('other process refuses write to workspace',conflict(w,False)==3)
  check('other process refuses read from write-locked workspace',conflict(w,True)==3)
  check('other process refuses write to held endpoint',conflict(e,False)==3)
  check('other process can read endpoint',conflict(e,True)==0)
  check('can read real endpoint',ex(et)==1);buf=C.create_string_buffer(4)
  check('real endpoint content',lib.secret_durable_read(et,b'scope.bin',9,buf,4)==1 and buf.raw[:1]==b'e')
  check('refuse secondary replace',put(et,b'no')==-2);check('refuse secondary recovery',lib.secret_durable_recover_pending(et)==-2)
  check('release secondary',lib.secret_durable_close(et)==0);check('stale secondary refusal',ex(et)<0)
  check('separate endpoint lock released',conflict(e,False)==0);check('workspace still exclusive',conflict(w,False)==3)
  check('release workspace',lib.secret_durable_close(wt)==0);check('workspace released',conflict(w,False)==0)
  # A physically read-only endpoint open must not clean a recovery file.
  f=e/'.secret.pending';f.write_bytes(b'X');os.chmod(f,0o600);s=f.stat()
  wt=op(w,1);check('pending endpoint refuses write-path secondary open',op(e,4)==-11)
  check('secondary refusal releases external flock',conflict(e,False)==0)
  assert lib.secret_durable_close(wt)==0;wt=op(w,3);check('pending endpoint refuses recovery-path secondary open',op(e,4)==-11)
  assert lib.secret_durable_close(wt)==0;wt=op(w,0);et=op(e,4);check('read-only status may observe pending endpoint',et>0)
  check('unchanged pending file',f.read_bytes()==b'X' and f.stat().st_ino==s.st_ino)
  assert lib.secret_durable_close(et)==0 and lib.secret_durable_close(wt)==0
  # Generic recover must never remove an unknown/floor candidate; the
  # reserved read path admits only the ledger tag for the Blood parser.
  tmp=w/'.secret.pending'
  for tag,label in [(b'SECGFL04'+b'z'*32,'floor-image'),(b'SECG','truncated'),(b'arbitrary!'*3,'unknown')]:
   tmp.write_bytes(tag);os.chmod(tmp,0o600);wt=op(w,3);assert wt>0
   check(label+' denied generic cleanup',lib.secret_durable_recover_pending(wt)<0)
   tmpbuf=C.create_string_buffer(4096)
   check(label+' denied extraction',lib.secret_durable_read(wt,b'@pending-ledger',15,tmpbuf,4096)<0)
   assert lib.secret_durable_close(wt)==0
   check(label+' temp physically preserved',tmp.read_bytes()==tag);tmp.unlink()
 finally:
  for r in roots:
   assert r.parent==pathlib.Path('/tmp') and r.name.startswith('secret-ivy004-slotqa-') and not r.is_symlink()
   shutil.rmtree(r)
 print(json.dumps({'status':'pass','checks':len(results),'cases':results,'fixtureOnly':True,'exportedABI':'7-original-FFI-symbols','production':False},indent=2))
if __name__=='__main__':main()
