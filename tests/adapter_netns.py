#!/usr/bin/env python3
"""Exercise generated steer rules + wrapper + native recheck in an isolated netns."""
import argparse,json,os,signal,socket,socketserver,ssl,subprocess,sys,tempfile,threading,time
from pathlib import Path
from steer_plugin_fixture import isolated, setup
ROOT=Path(__file__).resolve().parents[1]
def inside(controller,binary):
 subprocess.run(['ip','link','set','lo','up'],check=True)
 subprocess.run(['ip','address','add','198.51.100.2/32','dev','lo'],check=True)
 Path('/proc/sys/net/netfilter/nf_conntrack_acct').write_text('1\n')
 with tempfile.TemporaryDirectory(prefix='recheck-adapter-') as d:
  p=Path(d);cert=p/'cert';key=p/'key'
  subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=dpi.test','-addext','subjectAltName=DNS:dpi.test','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
  # Keep the emulated LAN separate: loopback replies must not be classified as new LAN traffic.
  subprocess.run(['ip','link','add','lanstub','type','veth','peer','name','stubpeer'],check=True)
  spec,rules=setup(p,controller,binary,'lanstub','lo')
  subprocess.run(['nft','-f','-'],input=rules,text=True,check=True,capture_output=True)
  # Local clients do not enter LAN prerouting before their first OUTPUT.
  # Explicit tagging models a LAN-classified user flow without probe bit.
  fixture='''table inet adapter_fixture {
 chain tag { type filter hook output priority -140; policy accept;
  meta mark 0x00100000 ct mark set 0x00100000
 }
 chain dpi { type filter hook input priority 0; policy accept;
  ip daddr 198.51.100.2 tcp dport 8443 ip length > 300 @th,256,8 0x16 drop
 }
}'''
  subprocess.run(['nft','-f','-'],input=fixture,text=True,check=True,capture_output=True)
  ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
  class Handler(socketserver.BaseRequestHandler):
   def handle(self):
    try:
     self.request.settimeout(4)
     with ctx.wrap_socket(self.request,server_side=True) as s:
      s.recv(4096);s.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n'+b'x'*65536)
    except (OSError,ssl.SSLError):pass
  class Server(socketserver.ThreadingMixIn,socketserver.TCPServer):
   allow_reuse_address=True;daemon_threads=True
  log=p/'log';client=ssl.create_default_context(cafile=str(cert));attempts=0
  with Server(('198.51.100.2',8443),Handler) as server,log.open('w') as output:
   threading.Thread(target=server.serve_forever,daemon=True).start()
   proc=subprocess.Popen([str(controller),'supervise','--spec',str(spec),'--state-dir',str(p/'state')],stdout=output,stderr=subprocess.STDOUT)
   try:
    until=time.monotonic()+3
    while 'event=ready' not in log.read_text():
     if proc.poll() is not None or time.monotonic()>until:raise RuntimeError(log.read_text())
     time.sleep(.02)
    data=b'';until=time.monotonic()+9
    while time.monotonic()<until:
     attempts+=1
     try:
      with socket.socket() as raw:
       raw.settimeout(4);raw.setsockopt(socket.SOL_SOCKET,socket.SO_MARK,0x00100000);raw.connect(('198.51.100.2',8443))
       with client.wrap_socket(raw,server_hostname='dpi.test') as s:
        s.sendall(b'GET / HTTP/1.1\r\nHost: dpi.test\r\nConnection: close\r\n\r\n');data=b''
        while True:
         chunk=s.recv(8192)
         if not chunk:break
         data+=chunk
      if data.split(b'\r\n\r\n',1)[-1]==b'x'*65536:break
     except (OSError,ssl.SSLError):pass
    text=log.read_text();assert data.split(b'\r\n\r\n',1)[-1]==b'x'*65536,text
    assert 'event=tls-silent ' in text and 'event=confirmed ' in text,text
    status=json.loads(subprocess.check_output([str(controller),'status','--spec',str(spec),'--state-dir',str(p/'state')],text=True))
    assert status['outputs']['adaptive']['up'],status
    print(json.dumps({'test':'steer plugin namespace','attempts':attempts,'body_bytes':65536,'probe_route_mark':True,'supervisor_started_wrapper':True,'user_not_classified_as_probe':True,'rules':rules,'status':status,'log':text},indent=2))
   finally:
    if proc.poll() is None:proc.send_signal(signal.SIGTERM);proc.wait(timeout=5)
    server.shutdown()
   assert proc.returncode==0,log.read_text()
if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('--controller',type=Path,required=True);a.add_argument('--binary',type=Path,default=ROOT/'build/steer-dpi-live');a.add_argument('--inside',action='store_true');v=a.parse_args()
 if v.inside:inside(v.controller.resolve(),v.binary.resolve())
 else:isolated([str(Path(__file__).resolve()),'--inside','--controller',str(v.controller.resolve()),'--binary',str(v.binary.resolve())])
