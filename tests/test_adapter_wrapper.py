#!/usr/bin/env python3
import json,os,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix='recheck-wrapper-') as d:
 p=Path(d);mock=p/'engine';cfg=p/'config';marker=p/'injected'
 mock.write_text('#!/usr/bin/env python3\nimport json,sys\nprint(json.dumps(sys.argv[1:]))\n');mock.chmod(0o700)
 def run(queue,text):
  cfg.write_text(text)
  return subprocess.run([str(ROOT/'integration/steer/steer-recheck'),str(queue),str(cfg)],env={**os.environ,'RECHECK_BINARY':str(mock)},capture_output=True,text=True)
 for queue,route in [(9000,'1074790400'),(9002,'1075838976'),(9508,'1341128704')]:
  r=run(queue,'interface=lo\nepoch=7\nstate=/tmp/recheck.cache')
  assert r.returncode==0,r.stderr
  args=json.loads(r.stdout);assert args[args.index('--queue')+1]==str(queue)
  assert args[args.index('--watch-queue')+1]==str(queue+1)
  assert args[args.index('--probe-route-mark')+1]==route,args
  assert args[args.index('--probe-mark')+1]=='0x1000'
  assert args[-2:]==['--state','/tmp/recheck.cache']
 for queue in [8998,9001,9510,'09000','x']:
  assert run(queue,'epoch=1').returncode!=0
 for text in ['queue=341','skip-mark=0','mods=fake:md5','epoch=','\n'.join(['epoch=1']*17),'ca='+('x'*513)]:
  assert run(9000,text).returncode!=0,text
 literal='ca=/tmp/$(touch '+str(marker)+')\n'
 r=run(9000,literal);assert r.returncode==0 and not marker.exists()
 assert json.loads(r.stdout)[-1]==literal.strip().split('=',1)[1]
 r=run(9000,'epoch=1');assert '--strict' not in json.loads(r.stdout) # по умолчанию fail-open
 r=run(9000,'epoch=1\nstrict\ncache-limit=1000\nfamily-limit=500\npredict-limit=0');assert r.returncode==0,r.stderr
 args=json.loads(r.stdout);assert '--strict' in args and args[args.index('--cache-limit')+1]=='1000' and args[args.index('--family-limit')+1]=='500'
 assert run(9000,'strict=1').returncode!=0
 print('adapter queue/mark boundaries, whitelist and literal argument tests passed')
