#!/usr/bin/env python3
"""Produce a single self-contained C compilation unit, from the pinned V3 POSIX ABI.
Prefix changes only to a segregated V4 synthetic-root family. Do not use in production.
No alternate directories, unrestricted file descriptor or second writer exported.
"""
import argparse,hashlib,pathlib,sys
P=pathlib.Path(__file__).resolve().parent
UP=P.parents[2]/'secret-ivy003/prototype-v3/durable/posix_bridge.c'
PIN='4b95f78cb7f6bc74665accf91cd7f9e4a1fd6f5c3b35717e00dd07ce1349c6ba'
PUB='open_mode open close recover_pending exists read replace'.split()
PUB=['secret_durable_'+s for s in PUB]
STATIC='mu basefd rootfd lockfd current serial open_mode observed_pending pending_snapshot root_leaf lock_name pending_name allowed leaf root_name same_inode stable_meta good_dir good_file good_base syncfd reset anchored inspect_pending directory_empty get_file expect_file'.split()
def once(s,a,b):
 if s.count(a)!=1:raise ValueError('pinned source shape changed')
 return s.replace(a,b)
def names(s,n,prefix):
 return ''.join('#define '+k+' '+prefix+k+'\n' for k in n)+s+'\n'+''.join('#undef '+k+'\n' for k in reversed(n))
def render():
 raw=UP.read_bytes();assert hashlib.sha256(raw).hexdigest()==PIN
 s=once(raw.decode(),'/tmp/secret-ivy003-','/tmp/secret-ivy004-')
 s=once(s,'serial==INT_MAX','serial>=((1<<30)-1)')
 for k in PUB:s=once(s,'int32_t '+k+'(','static int32_t '+k+'(')
 # Read-only secondary cannot reach recovery, content modification or lock creation.
 # open_mode receives the literal MODE_READ exclusively via dispatcher; restrict here too.
 ro=s[:s.index('static int expect_file(')]
 start=ro.index('static int32_t secret_durable_recover_pending(');end=ro.index('/* Load exact path',start)
 ro=ro[:start]+ro[end:];ro=once(ro,'if(mode<MODE_READ||mode>MODE_RECOVER)','if(mode!=MODE_READ)')
 return names(s,PUB,'v4p_')+names(ro,STATIC+PUB,'v4r_')+(P/'two_slots.c.inc').read_text()
if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('output',type=pathlib.Path);v=a.parse_args();v.output.write_text(render())
