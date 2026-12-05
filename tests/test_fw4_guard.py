#!/usr/bin/env python3
"""Check rendered exclusions against the kernel, inside an isolated namespace."""
import json,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from fw4_recheck_guard import transaction
if '--inside' not in sys.argv:
 subprocess.run(['sudo','-n','unshare','--net',sys.executable,str(Path(__file__).resolve()),'--inside'],check=True)
 sys.exit(0)
subprocess.run(['ip','link','set','lo','up'],check=True)
rules='''table inet fw4 {
 flowtable ft { hook ingress priority 0; devices = { lo }; }
 chain forward { type filter hook forward priority 0; policy accept;
  meta l4proto {tcp, udp} counter flow add @ft
  ct state established accept
 }
}'''
subprocess.run(['nft','-f','-'],input=rules,text=True,check=True)
def snapshot():return json.loads(subprocess.check_output(['nft','-j','-a','list','chain','inet','fw4','forward'],text=True))
for marks in [[0x100000],[0x100000,0x200000]]:
 subprocess.run(['nft','-j','-f','-'],input=json.dumps(transaction(snapshot(),marks)),text=True,check=True)
 rs=[i['rule'] for i in snapshot()['nftables'] if 'rule' in i]
 assert len(rs)==2 and len(rs[0]['expr'])==4
 right=rs[0]['expr'][0]['match']['right'];assert (right['set'] if isinstance(right,dict) else [right])==marks
 assert rs[1]['expr'][-1]=={'accept':None},rs[1]
for marks in [[],[0],[0x100001],[0x10000000]]:
 try:transaction(snapshot(),marks)
 except ValueError:pass
 else:raise AssertionError(marks)
try:transaction({'nftables':[]},[0x100000])
except ValueError:pass
else:raise AssertionError('missing offload silently accepted')
print('kernel JSON replace, guard update, unrelated rule preservation and invalid marks passed')
