#!/usr/bin/env python3
"""LAN -> router/SNAT/recheck -> independent WAN peer, no host network changes."""
import argparse,json,os,signal,socket,socketserver,ssl,subprocess,sys,tempfile,threading,time
from pathlib import Path
from steer_plugin_fixture import isolated, setup
ROOT=Path(__file__).resolve().parents[1]
def run(*args,**kw):
 try:return subprocess.run(list(args),check=True,**kw)
 except subprocess.CalledProcessError as e:
  if e.stderr:print(e.stderr,file=sys.stderr)
  raise
def wait(path,timeout=5):
 end=time.monotonic()+timeout
 while not path.exists():
  if time.monotonic()>end:raise RuntimeError('missing '+str(path))
  time.sleep(.02)
def role(which,p,dependencies=None):
 if dependencies:sys.path.insert(0,dependencies)
 (p/(which+'.namespace')).write_text(str(os.getpid()));wait(p/(which+'.start'))
 run('ip','link','set','lo','up');run('ip','link','set','peer0','up')
 address='198.51.100.2/24' if which=='wan' else '10.77.0.2/24'
 run('ip','addr','add',address,'dev','peer0')
 if which=='wan':
  if dependencies:run('ip','addr','add','198.51.100.3/24','dev','peer0')
  rules='''table inet peer_dpi {
   chain in { type filter hook input priority 0; policy accept;
    ip saddr 10.77.0.0/24 counter drop comment "private-leak"
    tcp dport 8443 ip length > 300 @th,256,8 0x16 counter drop comment "blocked-hello"
   }
  }'''
  run('nft','-f','-',input=rules,text=True,capture_output=True)
  udp_done=threading.Event();udp_peers=[];udp_sockets=[];udp_records=[]
  def udp_server(sock):
   fakes={};blocked=set();port=sock.getsockname()[1]
   while not udp_done.is_set():
    try:data,addr=sock.recvfrom(4096)
    except socket.timeout:continue
    except OSError:break
    udp_records.append({'ms':round(time.monotonic()*1000),'port':port,'peer':addr,'size':len(data),'prefix':data[:8].hex()})
    (p/'wan.udp-records').write_text(json.dumps(udp_records))
    if port==3490:
     udp_peers.append({'peer':addr,'port':port,'opaque_hex':data.hex()})
     sock.sendto(data,addr);continue
    if len(data)==100 and data[4:8]==bytes.fromhex('2112a442'):
     fakes[addr]=fakes.get(addr,0)+1
     # A valid response to a FAKE transaction must not confirm discovery.
     sock.sendto(b'\x01\x01\x00\x0c'+data[4:20]+b'\x00\x20\x00\x08\x00\x01\x11\x22\x33\x44\x55\x66',addr)
     continue
    if len(data)==1200 and data[0]&0x80:continue
    if len(data)!=74 or data[:4]!=b'\0\1\0F':continue
    if port==3481 and not fakes.get(addr):blocked.add(addr)
    if addr in blocked or fakes.get(addr,0)<2:continue
    udp_peers.append({'peer':addr,'port':port,'fake_count':fakes[addr]})
    sock.sendto(b'\0\2\0F'+data[4:8]+b'198.51.100.1\0'.ljust(64,b'\0')+b'\xaf\xc8',addr)
  for port in (3478,3479,3480,3481,3490):
   sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);sock.bind(('198.51.100.2',port));sock.settimeout(.1)
   udp_sockets.append(sock);threading.Thread(target=udp_server,args=(sock,),daemon=True).start()
  h3_stop=None
  if dependencies:
   from routed_h3_peer import start
   h3_stop=start(p)
  ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(p/'cert',p/'key')
  lock=threading.Lock();peers=[]
  class Handler(socketserver.BaseRequestHandler):
   def handle(self):
    try:
     self.request.settimeout(5)
     with ctx.wrap_socket(self.request,server_side=True) as s:
      s.recv(4096)
      with lock:peers.append(self.client_address);(p/'wan.peers').write_text(json.dumps(peers))
      s.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n'+b'x'*65536)
    except (OSError,ssl.SSLError):pass
  class Server(socketserver.ThreadingMixIn,socketserver.TCPServer):
   allow_reuse_address=True;daemon_threads=True
  with Server(('198.51.100.2',8443),Handler) as server:
   threading.Thread(target=server.serve_forever,daemon=True).start();(p/'wan.listening').touch();wait(p/'wan.stop',45)
   (p/'wan.rules').write_text(subprocess.check_output(['nft','-j','list','table','inet','peer_dpi'],text=True));server.shutdown()
  if h3_stop:h3_stop()
  udp_done.set()
  for sock in udp_sockets:sock.close()
  (p/'wan.udp-peers').write_text(json.dumps(udp_peers))
 else:
  run('ip','route','add','default','via','10.77.0.1');ctx=ssl.create_default_context(cafile=str(p/'cert'))
  results=[];body=b''
  for n in range(3):
   before=time.monotonic()
   try:
    with socket.socket() as raw:
     raw.settimeout(4);raw.bind(('10.77.0.2',55000+n));raw.connect(('198.51.100.2',8443))
     with ctx.wrap_socket(raw,server_hostname='dpi.test') as s:
      s.sendall(b'GET / HTTP/1.1\r\nHost: dpi.test\r\nConnection: close\r\n\r\n');data=b''
      while True:
       chunk=s.recv(8192)
       if not chunk:break
       data+=chunk
    body=data.split(b'\r\n\r\n',1)[1];results.append({'attempt':n,'ms':round((time.monotonic()-before)*1000,2),'body_bytes':len(body)})
    if body==b'x'*65536:break
   except (OSError,ssl.SSLError) as e:results.append({'attempt':n,'ms':round((time.monotonic()-before)*1000,2),'error':type(e).__name__+': '+str(e)})
  (p/'client.result').write_text(json.dumps(results));assert body==b'x'*65536,results
  udp_results=[]
  for port in (3478,3479,3480,3481,3478):
   with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
    sock.settimeout(2);sock.bind(('10.77.0.2',56000+len(udp_results)))
    transaction=os.urandom(4);request=b'\0\1\0F'+transaction+bytes(64)+b'\x2d\x31'
    before=time.monotonic();sock.sendto(request,('198.51.100.2',port))
    while True:
     reply=sock.recv(4096)
     if reply[:4]==b'\0\2\0F' and reply[4:8]==transaction:break
    udp_results.append({'port':port,'ms':round((time.monotonic()-before)*1000,2),'correlated':True})
  opaque=b'\x80\x78'+os.urandom(158)
  with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
   sock.settimeout(1);sock.sendto(opaque,('198.51.100.2',3490));assert sock.recv(4096)==opaque
  (p/'client.udp-result').write_text(json.dumps(udp_results));(p/'client.opaque').write_text(opaque.hex())
  if dependencies:
   from routed_h3_peer import client
   client(p)

def inside(controller,binary,offload=False,dependencies=None):
 run('ip','link','set','lo','up');Path('/proc/sys/net/ipv4/ip_forward').write_text('1\n');Path('/proc/sys/net/netfilter/nf_conntrack_acct').write_text('1\n')
 with tempfile.TemporaryDirectory(prefix='recheck-routed-') as d:
  p=Path(d);children=[];supervisor=None;logs=[]
  try:
   run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=dpi.test','-addext','subjectAltName=DNS:dpi.test','-keyout',str(p/'key'),'-out',str(p/'cert'),capture_output=True)
   for which,iface,address in [('wan','wan0','198.51.100.1/24'),('client','lan0','10.77.0.1/24')]:
    out=(p/(which+'.log')).open('w');logs.append(out)
    child=subprocess.Popen(['unshare','--net',sys.executable,str(Path(__file__).resolve()),'--role',which,'--directory',str(p),*(['--python-path',dependencies] if dependencies else [])],stdout=out,stderr=subprocess.STDOUT);children.append(child)
    wait(p/(which+'.namespace'));pid=(p/(which+'.namespace')).read_text()
    run('ip','link','add',iface,'type','veth','peer','name','peer0');run('ip','link','set','peer0','netns',pid)
    run('ip','addr','add',address,'dev',iface);run('ip','link','set',iface,'up')
    if which=='wan':(p/'wan.start').touch();wait(p/'wan.listening')
   spec,rules=setup(p,controller,binary,'lan0','wan0')
   run('nft','-f','-',input=rules,text=True,capture_output=True)
   nat='''table ip fixture_nat { chain out { type nat hook postrouting priority srcnat; policy accept;
    ip saddr 10.77.0.0/24 oifname "wan0" meta l4proto { tcp, udp } snat to 198.51.100.1:45000-45100
   }
  }'''
   run('nft','-f','-',input=nat,text=True,capture_output=True)
   if offload:
    fixture='''table inet fixture_flow {
     flowtable ft { hook ingress priority 0; devices = { lan0, wan0 }; }
     chain forward { type filter hook forward priority 0; policy accept;
      ct mark & 0x80000000 == 0 meta l4proto { tcp, udp } counter flow add @ft
     }
    }'''
    run('nft','-f','-',input=fixture,text=True,capture_output=True)
   out=(p/'supervisor.log').open('w');logs.append(out)
   # Use the normal daemon (not standalone supervise): it owns the rtnetlink subscription.
   supervisor=subprocess.Popen([str(controller),'daemon','--supervise','--socket',str(p/'ctl.sock'),
                                '--lists-dir',str(p/'lists'),'--spec',str(spec),'--state-dir',str(p/'state')],
                               env={**os.environ,'STEER_CTL_ENABLED':'1','STEER_PLUGIN_AUTO':'0'},stdout=out,stderr=subprocess.STDOUT)
   until=time.monotonic()+3
   while 'event=ready ' not in (p/'supervisor.log').read_text():
    if supervisor.poll() is not None or time.monotonic()>until:raise RuntimeError((p/'supervisor.log').read_text())
    time.sleep(.02)
   (p/'client.start').touch();children[1].wait(timeout=30);assert children[1].returncode==0,(p/'client.log').read_text()
   (p/'wan.stop').touch();children[0].wait(timeout=5)
   result=json.loads((p/'client.result').read_text());peer=json.loads((p/'wan.peers').read_text());log=(p/'supervisor.log').read_text()
   assert any(r.get('body_bytes')==65536 for r in result),result
   assert 'event=confirmed ' in log and 'event=client-reset ' in log,log
   assert 'reset' in result[0].get('error','').lower(),result
   assert all(addr=='198.51.100.1' for addr,port in peer),peer
   assert any(45000<=port<=45100 for addr,port in peer),peer
   counters=[]
   for item in json.loads((p/'wan.rules').read_text())['nftables']:
    r=item.get('rule',{})
    if r.get('comment')=='private-leak':counters += [e['counter']['packets'] for e in r['expr'] if 'counter' in e]
   assert counters==[0],counters
   udp_result=json.loads((p/'client.udp-result').read_text());udp_peers=json.loads((p/'wan.udp-peers').read_text())
   assert 'event=udp-discovery-class-trial' in log and 'event=udp-correlated-progress' in log,log
   assert all(r['ms']<700 for r in udp_result[:3]),udp_result
   assert all(r['ms']<100 for r in udp_result[3:]),udp_result
   assert all(r['peer'][0]=='198.51.100.1' and 45000<=r['peer'][1]<=45100 for r in udp_peers),udp_peers
   opaque_peers=[r for r in udp_peers if r['port']==3490]
   assert len(opaque_peers)==1 and opaque_peers[0]['opaque_hex']==(p/'client.opaque').read_text(),opaque_peers
   h3_result=[]
   if dependencies:
    h3_result=json.loads((p/'client.h3-result').read_text());h3_peers=json.loads((p/'wan.h3-peers').read_text())
    assert all(r['elapsed_ms']<700 for r in h3_result[1:]),h3_result
    assert any(r.get('accepted') and 45000<=r['peer'][1]<=45100 for r in h3_peers),h3_peers
    assert all(r['peer'][0]=='198.51.100.1' for r in h3_peers),h3_peers
   def output_state():
    report=json.loads(subprocess.check_output([controller,'status','--spec',spec,'--state-dir',p/'state'],text=True))
    return report['outputs']['adaptive']
   old=output_state();assert old['up'],old
   run('ip','addr','add','192.0.2.9/32','dev','wan0')
   until=time.monotonic()+5
   while True:
    new=output_state()
    if new['up'] and new['plugin']['state']['epoch']!=old['plugin']['state']['epoch']:break
    if time.monotonic()>until:raise RuntimeError('WAN epoch did not change: '+str(new))
    time.sleep(.05)
   assert old['plugin']['state']['pid']==new['plugin']['state']['pid']
   assert (old['queue'],old['watch_queue'])==(new['queue'],new['watch_queue'])
   print(json.dumps({'wan_epoch_change':True,'h3':h3_result,'test':'routed steer adapter','guarded_flowtable_present':offload,'forced_source_port_nat':True,'private_source_leaks':0,'client':result,'peer':peer,'udp':udp_result,'udp_peers':udp_peers,'opaque_udp_unchanged':True,'log':log},indent=2))
  except Exception:
   for f in ['supervisor.log','client.log','wan.log','client.h3-result','wan.h3-peers','wan.udp-records']:
    if (p/f).exists():print(f+'\n'+(p/f).read_text(),file=sys.stderr)
   raise
  finally:
   if supervisor and supervisor.poll() is None:supervisor.send_signal(signal.SIGTERM);supervisor.wait(timeout=5)
   for child in children:
    if child.poll() is None:child.terminate();child.wait(timeout=3)
   for out in logs:out.close()
if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('--role',choices=['wan','client']);a.add_argument('--directory',type=Path);a.add_argument('--inside',action='store_true');a.add_argument('--python-path');a.add_argument('--controller',type=Path);a.add_argument('--flow-offload',action='store_true');a.add_argument('--binary',type=Path,default=ROOT/'build/steer-dpi-live');v=a.parse_args()
 if v.role:role(v.role,v.directory,v.python_path)
 elif v.inside:inside(v.controller.resolve(),v.binary.resolve(),v.flow_offload,v.python_path)
 else:isolated([str(Path(__file__).resolve()),'--inside','--controller',str(v.controller.resolve()),'--binary',str(v.binary.resolve()),*(['--flow-offload'] if v.flow_offload else []),*(['--python-path',str(Path(v.python_path).resolve())] if v.python_path else [])])
