#!/usr/bin/env python3
"""Real hook/jsonfilter/native process; netifd is the controlled test input."""
import argparse,json,os,signal,subprocess,sys,tempfile,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def inside(parser,binary):
 with tempfile.TemporaryDirectory(prefix='recheck-wan-') as directory:
  p=Path(directory);runtime=p/'runtime';runtime.mkdir(mode=0o700);tools=p/'tools';tools.mkdir();status=p/'status'
  (tools/'jsonfilter').symlink_to(parser)
  ubus=tools/'ubus';ubus.write_text('#!/usr/bin/env python3\nimport os,sys\nassert sys.argv[1:]==["-t","2","call","network.interface.wan","status"]\nprint(open(os.environ["RECHECK_STATUS_INPUT"]).read())\n');ubus.chmod(0o700)
  mapping=p/'map';mapping.write_text('9000 wan\n');sysnet=p/'net';sysnet.mkdir()
  for n in ('wan0','wan1'):
   subprocess.run(['ip','link','add',n,'type','dummy'],check=True);subprocess.run(['ip','link','set',n,'up'],check=True)
   (sysnet/n).mkdir();(sysnet/n/'ifindex').write_text(str(json.loads(subprocess.check_output(['ip','-j','link','show',n]))[0]['ifindex']))
  env={**os.environ,'PATH':str(tools)+':'+os.environ['PATH'],'RECHECK_WAN_MAP':str(mapping),'RECHECK_RUNTIME_DIR':str(runtime),'RECHECK_SYS_NET':str(sysnet),'RECHECK_STATUS_INPUT':str(status),'ACTION':'ifup','INTERFACE':'wan'}
  hook=ROOT/'integration/openwrt/recheck-wan-event';path=runtime/'9000.path';pidfile=runtime/'9000.pid'
  current={'up':True,'l3_device':'wan0','ipv4-address':[{'address':'198.51.100.1'}],'route':[{'nexthop':'198.51.100.254'}]}
  def event(**override):
   status.write_text(json.dumps(current));before=time.monotonic()
   r=subprocess.run(['sh',str(hook)],env={**env,**override},capture_output=True,text=True,timeout=5)
   assert r.returncode==0,(r.stdout,r.stderr)
   return round((time.monotonic()-before)*1000,2)
  event();first=path.read_text();assert first.endswith(' wan0\n')
  log=p/'live.log';out=log.open('w');proc=None;foreign=None;foreign_out=None
  def wait(marker):
   until=time.monotonic()+3
   while marker not in log.read_text():
    assert proc.poll() is None and time.monotonic()<until,log.read_text()
    time.sleep(.01)
  try:
   proc=subprocess.Popen([str(binary),'--queue','9000','--watch-queue','9001','--skip-mark','0xe0000000','--probe-mark','0x1000','--learn','--path-file',str(path),'--pid-file',str(pidfile)],stdout=out,stderr=subprocess.STDOUT)
   wait('event=ready');until=time.monotonic()+2
   while not pidfile.exists():assert time.monotonic()<until;time.sleep(.01)
   identity=pidfile.read_text();assert int(identity.split()[0])==proc.pid
   inode=path.stat().st_ino;event();assert path.stat().st_ino==inode and path.read_text()==first
   current['ipv4-address'][0]['address']='198.51.100.2';delay=event();second=path.read_text();assert second!=first
   wait('event=path-changed epoch='+second.split()[0]+' interface=wan0')
   current['l3_device']='wan1';event();third=path.read_text();wait('event=path-changed epoch='+third.split()[0]+' interface=wan1')
   current['up']=False;event(ACTION='ifdown');down=path.read_text();assert down.endswith(' -\n');wait('event=path-changed epoch='+down.split()[0]+' interface=-')
   current['up']=True;event();wait('event=path-changed epoch='+third.split()[0]+' interface=wan1')
   marker_count=log.read_text().count('event=path-changed')
   # A reused PID with a different birth cookie must not receive the signal.
   pid,birth=identity.split();pidfile.write_text(pid+' '+str(int(birth)+1)+'\n')
   current['ipv4-address'][0]['address']='198.51.100.3';event();time.sleep(.04)
   assert log.read_text().count('event=path-changed')==marker_count
   pidfile.write_text(identity)
   # A valid engine/queue/path in another namespace must also be ignored.
   path.write_text('1 -\n');foreign_out=(p/'foreign.log').open('w');foreign_pid=p/'foreign.pid'
   foreign=subprocess.Popen(['unshare','--net',str(binary),'--queue','9000','--skip-mark','0xe0000000','--probe-mark','0x1000','--path-file',str(path),'--pid-file',str(foreign_pid)],stdout=foreign_out,stderr=subprocess.STDOUT)
   until=time.monotonic()+3
   while not foreign_pid.exists():assert foreign.poll() is None and time.monotonic()<until,(p/'foreign.log').read_text();time.sleep(.01)
   pidfile.write_text(foreign_pid.read_text());current['ipv4-address'][0]['address']='198.51.100.4';event();time.sleep(.04)
   assert 'event=path-changed' not in (p/'foreign.log').read_text()
   pidfile.write_text(identity);current['ipv4-address'][0]['address']='198.51.100.5';event()
   wait('event=path-changed epoch='+path.read_text().split()[0])
   saved=path.read_text();event(INTERFACE='lan');assert path.read_text()==saved
   mapping.write_text('9000 wan\n9000 other\n');status.write_text(json.dumps(current))
   rejected=subprocess.run(['sh',str(hook)],env=env,capture_output=True,timeout=5);assert rejected.returncode==2 and path.read_text()==saved
   print(json.dumps({'test':'WAN event namespace','address_change':True,'interface_change':True,'down_invalidates':True,'stable_event_no_write':True,'pid_birth_mismatch_ignored':True,'other_namespace_ignored':True,'unmapped_event_ignored':True,'duplicate_map_rejected':True,'event_publish_ms':delay,'log':log.read_text()},indent=2))
  finally:
   for child in (proc,foreign):
    if child and child.poll() is None:child.send_signal(signal.SIGTERM);child.wait(timeout=4)
   out.close()
   if foreign_out:foreign_out.close()
  assert not pidfile.exists()
if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('--inside',action='store_true');a.add_argument('--jsonfilter',type=Path,required=True);a.add_argument('--binary',type=Path,default=ROOT/'build/steer-dpi-live');v=a.parse_args()
 if v.inside:inside(v.jsonfilter.resolve(),v.binary.resolve())
 else:subprocess.run(['sudo','-n','unshare','--net',sys.executable,str(Path(__file__).resolve()),'--inside','--jsonfilter',str(v.jsonfilter.resolve()),'--binary',str(v.binary.resolve())],check=True)
