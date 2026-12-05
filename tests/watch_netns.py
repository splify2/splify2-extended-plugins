#!/usr/bin/env python3
"""Observe partial TLS bodies with 128-byte NFQUEUE copies in an isolated netns.
No host routing/firewall changes; the watcher must never reset or modify data.
"""
import argparse,json,os,signal,socket,socketserver,ssl,subprocess,sys,tempfile,threading,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def inside(binary):
 subprocess.run(['ip','link','set','lo','up'],check=True)
 Path('/proc/sys/net/netfilter/nf_conntrack_acct').write_text('1\n')
 with tempfile.TemporaryDirectory(prefix='recheck-watch-') as directory:
  tmp=Path(directory);cert=tmp/'cert';key=tmp/'key'
  subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=dpi.test','-addext','subjectAltName=DNS:dpi.test','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
  ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
  mode={'partial':True,'control':None}
  class Handler(socketserver.BaseRequestHandler):
   def handle(self):
    try:
     with ctx.wrap_socket(self.request,server_side=True) as stream:
      stream.settimeout(3);request=stream.recv(4096)
      if request.startswith(b'GET /healthy '):
       stream.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n'+b'x'*65536);time.sleep(2);return
      working=False
      if mode['control']=='wire':
       working=subprocess.run(['nft','get','element','inet','recheck_watch_test','md5_ports','{',str(self.client_address[1]),'}'],capture_output=True).returncode==0
      if request.startswith(b'GET /proof ') and mode['control']:
       body=b'not found' if mode['control']=='short' else b'x'*(20800 if mode['control']=='wire' and not working else 65536)
       status=404 if mode['control']=='short' else 200
       advertised=65536 if mode['control']=='wire' else len(body)
       header=f'HTTP/1.1 {status} Test\r\nContent-Length: {advertised}\r\n\r\n'.encode()
       if mode['control']=='late':time.sleep(.9);stream.sendall(header+body)
       elif mode['control']=='slow':
        stream.sendall(header+body[:20800]);time.sleep(.9);stream.sendall(body[20800:])
       else:stream.sendall(header+body)
       if mode['control']=='wire' and not working:time.sleep(1.5)
       return
      count=65536 if working or not mode['partial'] else 20800
      stream.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n')
      for off in range(0,count,1300):
       stream.sendall(b'x'*min(1300,count-off));time.sleep(.005)
      if mode['partial']:time.sleep(1.5)
    except (OSError,ssl.SSLError):pass
  class Server(socketserver.ThreadingMixIn,socketserver.TCPServer):
   allow_reuse_address=True;daemon_threads=True
  rules='''table inet recheck_watch_test {
 chain out { type filter hook output priority -150; policy accept;
  meta mark & 0x40000000 != 0 return
  ip daddr 127.0.0.1 tcp dport 8443 ct original packets <= 12 queue flags bypass to 311
  ip saddr 127.0.0.1 tcp sport 8443 ct reply packets <= 8 queue flags bypass to 311
  ip daddr 127.0.0.1 tcp dport 8443 ct original packets 13-64 queue flags bypass to 312
  ip saddr 127.0.0.1 tcp sport 8443 ct reply packets 9-64 queue flags bypass to 312
 }
}'''
  subprocess.run(['nft','-f','-'],input=rules,text=True,check=True)
  log=tmp/'log';results={};logs=[]
  with Server(('127.0.0.1',8443),Handler) as server:
   threading.Thread(target=server.serve_forever,daemon=True).start()
   for partial,control in ((True,None),(False,None),(True,'short'),(True,'full')):
    mode['partial']=partial;mode['control']=control
    with log.open('w') as output:
     extra=['--learn','--watch-active','--probe-resource','https://dpi.test:8443/proof'] if control else []
     proc=subprocess.Popen([str(binary),'--queue','311','--watch-queue','312','--skip-mark','0x40000000','--probe-mark','0x1000','--interface','lo','--ca',str(cert)]+extra,stdout=output,stderr=subprocess.STDOUT)
     try:
      end=time.monotonic()+3
      while 'event=ready' not in log.read_text():
       if proc.poll() is not None or time.monotonic()>end:raise RuntimeError(log.read_text())
       time.sleep(.02)
      client_ctx=ssl.create_default_context(cafile=str(cert))
      with socket.create_connection(('127.0.0.1',8443),timeout=3) as raw:
       with client_ctx.wrap_socket(raw,server_hostname='dpi.test') as stream:
        stream.sendall(b'GET / HTTP/1.1\r\nHost: dpi.test\r\n\r\n');received=b''
        while True:
         chunk=stream.recv(4096)
         if not chunk:break
         received+=chunk
      body=received.split(b'\r\n\r\n',1)[1]
      assert len(body)==(20800 if partial else 65536)
      text=log.read_text()
      if control:assert ('bulk-control-inconclusive' if control=='short' else 'bulk-control-healthy') in text,text
      else:assert ('event=bulk-stall-suspected' in text)==partial,text
      assert 'client-reset' not in text and 'probe-start' not in text,text
      results['partial_body_bytes' if partial else 'complete_body_bytes']=len(body)
     finally:
      if proc.poll() is None:proc.send_signal(signal.SIGTERM);proc.wait(timeout=3)
     text=log.read_text();assert proc.returncode==0,text
     assert 'modified=0' in text and 'send_errors=0' in text,text
     assert 'event=header-watch' in text and 'observed=0' not in text,text
     logs.append(text)
   # Warm body regression: actual MD5 fakes identify the successful
   # modification to an independent peer-side fixture, not a recipe ID.
   wire_rules="""add chain inet recheck_watch_test md5_input { type filter hook input priority 0; policy accept; }
add set inet recheck_watch_test md5_ports { type inet_service; flags dynamic,timeout; timeout 30s; }
add rule inet recheck_watch_test md5_input ip daddr 127.0.0.1 tcp dport 8443 meta mark & 0x40000000 != 0 tcp doff 13 ip length > 300 @th,416,8 0x16 update @md5_ports { tcp sport } drop
"""
   subprocess.run(['nft','-f','-'],input=wire_rules,text=True,check=True,capture_output=True)
   for control in ('full','slow','late','short','wire'):
    subprocess.run(['nft','flush','set','inet','recheck_watch_test','md5_ports'],check=True,capture_output=True)
    mode.update(partial=True,control=control)
    wall=int(time.time()*1000);state=tmp/'warm-cache'
    # A previous confirmed split with an unproven fake-MD5 sibling. This is
    # fixture setup through the real checkpoint reader, not a success claim.
    fields=[wall+300000,1,4,6,8443,1,0,'127.0.0.1','dpi.test',1,1,0,1,0,0,0]
    fields += [0]*18+[wall+604800000,3,1,2,1,1,0,0,0]
    state.write_text('DPI7 '+str(wall)+'\n'+' '.join(map(str,fields))+'\n');state.chmod(0o600)
    with log.open('w') as output:
     proc=subprocess.Popen([str(binary),'--queue','311','--watch-queue','312','--skip-mark','0x40000000','--probe-mark','0x1000','--interface','lo','--ca',str(cert),'--learn','--watch-active','--probe-resource','https://dpi.test:8443/proof','--state',str(state)],stdout=output,stderr=subprocess.STDOUT)
     try:
      end=time.monotonic()+3
      while 'event=ready' not in log.read_text():
       if proc.poll() is not None or time.monotonic()>end:raise RuntimeError(log.read_text())
       time.sleep(.02)
      warm_ctx=ssl.create_default_context(cafile=str(cert));received=b'';reset=False
      healthy=None
      if control=='wire':
       healthy=warm_ctx.wrap_socket(socket.create_connection(('127.0.0.1',8443),timeout=3),server_hostname='dpi.test')
       healthy.sendall(b'GET /healthy HTTP/1.1\r\nHost: dpi.test\r\n\r\n');hb=b''
       while b'\r\n\r\n' not in hb or len(hb.split(b'\r\n\r\n',1)[1])<65536:
        chunk=healthy.recv(4096)
        if not chunk:break
        hb+=chunk
       assert hb.split(b'\r\n\r\n',1)[1]==b'x'*65536
      with socket.create_connection(('127.0.0.1',8443),timeout=3) as raw:
       with warm_ctx.wrap_socket(raw,server_hostname='dpi.test') as stream:
        stream.sendall(b'GET / HTTP/1.1\r\nHost: dpi.test\r\n\r\n')
        try:
         while True:
          chunk=stream.recv(4096)
          if not chunk:break
          received+=chunk
        except (OSError,ssl.SSLError):reset=True
      end=time.monotonic()+3
      expected='bulk-switch-confirmed' if control=='wire' else 'bulk-control-inconclusive' if control=='short' else 'bulk-control-healthy'
      while expected not in log.read_text() and time.monotonic()<end:time.sleep(.02)
      text=log.read_text();assert expected in text,text
      assert 'recipe=1' in text and 'recipe=3' in text,text
      if control=='wire':
       assert 'event=client-reset ' in text,text
       latency=int(text.split('event=bulk-latency total_ms=')[1].split()[0]);assert latency<700,text
       with socket.create_connection(('127.0.0.1',8443),timeout=3) as raw:
        with warm_ctx.wrap_socket(raw,server_hostname='dpi.test') as stream:
         stream.sendall(b'GET / HTTP/1.1\r\nHost: dpi.test\r\n\r\n');retried=b''
         while b'\r\n\r\n' not in retried or len(retried.split(b'\r\n\r\n',1)[1])<65536:
          chunk=stream.recv(4096)
          if not chunk:break
          retried+=chunk
       assert retried.split(b'\r\n\r\n',1)[1]==b'x'*65536,text
       assert healthy.recv(1)==b'';healthy.close();results['parallel_healthy_not_reset']=True
       results['warm_body_switch_ms']=latency;results['warm_body_symptom_to_switch_ms']=int(text.split('symptom_ms=')[1].split()[0]);results['warm_body_retry_bytes']=65536
       assert results['warm_body_symptom_to_switch_ms']<1000,text
      else:
       assert not reset and 'client-reset' not in text and 'bulk-switch-confirmed' not in text,text
       if control=='slow':assert 'bulk-confirmation-deferred' in text,text
       results['warm_'+control+'_kept']=True
     finally:
      if proc.poll() is None:proc.send_signal(signal.SIGTERM);proc.wait(timeout=3)
    text=log.read_text();assert proc.returncode==0,text;logs.append(text)
    rows=[line.split()[1:] for line in state.read_text().splitlines() if line.startswith('E ')]
    assert len(rows)==1 and rows[0][9]==('3' if control=='wire' else '1'),rows
  print(json.dumps({'test':'128-byte header watcher','results':results,'logs':logs},indent=2))
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--inside',action='store_true');p.add_argument('--binary',type=Path,default=ROOT/'build/steer-dpi-live');a=p.parse_args()
 if a.inside:inside(a.binary.resolve())
 else:subprocess.run(['sudo','-n','unshare','--net',sys.executable,str(Path(__file__).resolve()),'--inside','--binary',str(a.binary.resolve())],check=True)
