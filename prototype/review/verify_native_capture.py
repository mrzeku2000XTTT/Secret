#!/usr/bin/env python3
"""Actual integrated native capture supplement, independently checks frame
and physical ledger correspondence, source-limited synthetic run only."""
import argparse,hashlib,json,stat,struct
from pathlib import Path
from verify_capture import verify,read_file,SCENARIO
H=Path(__file__).resolve().parent
PIN='e34d0e7abf071318a8d1680413da89bd441f882f33c3ef92bd902e4ddec748c9'
S=lambda b:hashlib.sha256(b).hexdigest()
def inspect(root,binary,logs):
 assert root.is_dir()and not root.is_symlink() and root.name.startswith('secret-ivy001-');assert root.stat().st_mode&0o077==0,'private temporary capture dir required'
 assert S(binary.read_bytes())==PIN,'replacement executable not allowed'
 frames=[root/f'message-{i}.bin'for i in range(1,9)];wire={i:read_file(p,65768)for i,p in enumerate(frames,1)}
 ledgers=[]
 for role,name in [(1,'sender'),(2,'recipient'),(3,'worker')]:
  p=root/f'{name}.ledger';raw=read_file(p,262144);assert len(raw)>=45 and raw[:8]==b'SECLOG01'and raw[8]==role
  body,checksum=raw[:-32],raw[-32:];assert hashlib.sha256(body).digest()==checksum
  (cnt,)=struct.unpack('<I',body[9:13]);expected=[s[0]for s in SCENARIO if role in s[1:3]];assert cnt==len(expected);at=13;last=0;rows=[]
  for slot in expected:
   assert at+12<=len(body);stamp,z=struct.unpack('<QI',body[at:at+12]);at+=12;assert stamp>=last and stamp>0 and 232<=z<=32768 and at+z<=len(body)
   assert body[at:at+z]==wire[slot],f'role {role} slot {slot} differs';rows.append({'slot':slot,'event_time':stamp,'wire_sha256':S(wire[slot])});last=stamp;at+=z
  assert at==len(body);ledgers.append({'role':name,'ledger_sha256':S(raw),'bytes':len(raw),'events':rows,'checksum_verified':True,'contains_exact_relay_packets':True,'malicious_rollback_integrity':False})
 result=verify(frames,[root,*logs]);result['native_binary_sha256']=PIN;result['physical_ledgers']=ledgers;result['capture_directory_private']=True;result['workspace_scope']='synthetic-local-v1';result['exact_physical_role_event_count']=sum(len(x['events'])for x in ledgers)
 # Independent status/receipt/log comparison against physical ledger prefix,
 # not just native self-reported root values. Exact positive capture only.
 roleid={'sender':1,'recipient':2,'worker':3};by_role={x['role']:x for x in ledgers};fr={x['slot']:x for x in result['frames']};step={x[0]:x for x in SCENARIO};rolecount={n:0 for n in roleid};statuses={n:{} for n in roleid};latest={n:None for n in roleid}
 log=root/'process.log';lines=read_file(log,256*1024).splitlines();reports=[json.loads(x)for x in lines];assert len(reports)==22
 expected=[('init',n,0)for n in roleid]+[(a,next(n for n,v in roleid.items()if v==st[idx]),st[0])for st in SCENARIO for a,idx in [('send',1),('receive',2)]]+[('status',n,0)for n in roleid]
 for row,(a,n,slot) in zip(reports,expected):
  assert row['ok']and row['mode']=='synthetic-local-v1'and row['action']==a and row['role']==n and row['slot']==slot and not row['duplicate']
  assert row['anchorAdapter']=='mock'and row['anchorStatus']=='unconfirmed'and row['anchorConfirmed']is False and row['networkContacted']is False and row['walletUsed']is False and row['productionAuthenticated']is False
  assert row['wireSha256']==(fr[slot]['wire_sha256']if slot else None)
  if slot:
   rolecount[n]+=1;kind=step[slot][5];task=step[slot][3];statuses[n][task]={1:'Offered',2:'Accepted',5:'Completed',6:'Receipted'}[kind]
   if kind==6:latest[n]=fr[slot]
  assert row['authenticatedMessages']==rolecount[n]and row['taskCount']==len(statuses[n])and row['parentStatus']==statuses[n].get(1)and row['childStatus']==statuses[n].get(2)
  assert row['receiptCommitment']==(latest[n]['receipt_commitment']if latest[n]else None)and row['mockAnchorRoot']==(latest[n]['mock_leaf_root']if latest[n]else None)
  events=by_role[n]['events'][:rolecount[n]];body=b'SECLOG01'+bytes([roleid[n]])+struct.pack('<I',len(events))
  for e in events:rw=wire[e['slot']];body+=struct.pack('<QI',e['event_time'],len(rw))+rw
  assert row['ledgerSha256']==S(body+hashlib.sha256(body).digest())and row['lastRecordedTime']==(events[-1]['event_time']if events else 0)
 result['process_log_exact_status_and_receipts']={'verified_lines':len(reports),'prefix_ledger_hashes_verified':len(reports),'three_final_roles_verified':True,'log_sha256':S(log.read_bytes())}
 assert result['exact_physical_role_event_count']==16 and result['mock_receipts_verified']==2
 assert S(binary.read_bytes())==PIN
 return result
def main():
 p=argparse.ArgumentParser();p.add_argument('--root',required=True,type=Path);p.add_argument('--binary',required=True,type=Path);p.add_argument('--logs',nargs='*',default=[],type=Path);p.add_argument('--out',type=Path,default=H/'CAPTURE-ACTUAL.json');a=p.parse_args();r=inspect(a.root,a.binary,a.logs);a.out.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(f"8 actual signed/decrypted relay frames; 16 matching physical ledger entries; 2 verified off-chain receipts; {len(r['relay_ledger_log_scan'])} bounded files scanned; zero plaintext or synthetic key hits; mock unconfirmed")
if __name__=='__main__':main()
