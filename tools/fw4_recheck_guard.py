#!/usr/bin/env python3
"""Render an nft JSON transaction; never changes the firewall itself."""
import argparse,copy,json,sys
MASK=0x0ff00000
TAG='[recheck offload guard]'
def transaction(snapshot,marks):
 marks=sorted(set(marks))
 if not marks or any(m<=0 or m & ~MASK or m & 0xfffff for m in marks):
  raise ValueError('marks must be nonzero steer output slots')
 guard={'match':{'op':'!=','left':{'&':[{'ct':{'key':'mark'}},MASK]},'right':{'set':marks}}}
 commands=[]
 for item in snapshot.get('nftables',[]):
  r=item.get('rule',{})
  if r.get('family')!='inet' or r.get('table')!='fw4':continue
  if not any(e.get('flow',{}).get('op')=='add' for e in r.get('expr',[])):continue
  if r.get('chain')!='forward' or not isinstance(r.get('handle'),int):
   raise ValueError('unsupported fw4 flow-add location; inspect rules before integration')
  r=copy.deepcopy(r);expr=r['expr'];comment=r.get('comment','')
  if TAG in comment:
   if not expr or expr[0].get('match',{}).get('left')!=guard['match']['left']:
    raise ValueError('existing guard changed unexpectedly')
   expr.pop(0)
  else:r['comment']=(comment+' '+TAG).strip()
  expr.insert(0,copy.deepcopy(guard))
  for e in expr:
   if 'counter' in e:e['counter']=None # Do not replay stale counter values.
  r.pop('index',None);commands.append({'replace':{'rule':r}})
 if not commands:raise ValueError('no fw4 forward flow-add rule found')
 return {'nftables':commands}
if __name__=='__main__':
 a=argparse.ArgumentParser(description=__doc__);a.add_argument('snapshot');a.add_argument('--mark',type=lambda x:int(x,0),action='append',required=True);v=a.parse_args()
 try:
  with open(v.snapshot) as f:snapshot=json.load(f)
  print(json.dumps(transaction(snapshot,v.mark),indent=2))
 except (ValueError,OSError) as e:sys.exit(str(e))
