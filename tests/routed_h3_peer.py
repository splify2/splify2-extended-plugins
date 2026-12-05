"""Independent aioquic test peer. No runtime dependency for recheck."""
import asyncio,json,logging,subprocess,threading,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def start(p):
 from aioquic.asyncio import serve
 from aioquic.asyncio.protocol import QuicConnectionProtocol
 from aioquic.buffer import Buffer
 from aioquic.h3.connection import H3Connection,H3_ALPN
 from aioquic.h3.events import HeadersReceived
 from aioquic.quic.configuration import QuicConfiguration
 from aioquic.quic.crypto import CryptoPair
 from aioquic.quic.packet import pull_quic_header,QuicPacketType
 logging.getLogger('quic').setLevel(logging.CRITICAL)
 loop=asyncio.new_event_loop();ready=threading.Event();servers=[];allowed=set();approved=set();observations=[];errors=[]
 class HTTP(QuicConnectionProtocol):
  def __init__(self,*a,**kw):super().__init__(*a,**kw);self.http=H3Connection(self._quic)
  def quic_event_received(self,event):
   for e in self.http.handle_event(event):
    if isinstance(e,HeadersReceived):
     self.http.send_headers(e.stream_id,[(b':status',b'200'),(b'content-length',b'65536')])
     self.http.send_data(e.stream_id,b'x'*65536,end_stream=True);self.transmit()
 def accepts(data,addr):
  try:
   buf=Buffer(data=data);h=pull_quic_header(buf,host_cid_length=8)
   if h.packet_type!=QuicPacketType.INITIAL:return True
   identity=(addr,h.destination_cid)
   if identity in allowed or addr in approved:return True
   crypt=CryptoPair();crypt.setup_initial(h.destination_cid,False,h.version)
   _,plain,_=crypt.decrypt_packet(data[:h.packet_length],buf.tell(),0)
   frames=Buffer(data=plain);offsets=[]
   while not frames.eof():
    kind=frames.pull_uint_var()
    if kind in (0,1):continue
    if kind==6:
     offsets.append(frames.pull_uint_var());frames.pull_bytes(frames.pull_uint_var())
    elif kind in (2,3):
     frames.pull_uint_var();frames.pull_uint_var();ranges=frames.pull_uint_var();frames.pull_uint_var()
     for _ in range(ranges):frames.pull_uint_var();frames.pull_uint_var()
     if kind==3:
      for _ in range(3):frames.pull_uint_var()
    else:break
   disorder=(p/'h3.disorder').exists()
   # Inspect only CRYPTO carrying the start of ClientHello. ACK-only
   # Initial and later fragments must not be mistaken for blocked hello.
   ok=((not offsets or all(offset>0 for offset in offsets)) and addr in approved) or (len(offsets)>=2 and (not disorder or offsets[0]>offsets[1]))
   observations.append({'ms':round(time.monotonic()*1000),'cid':h.destination_cid.hex(),'peer':addr,'offsets':offsets,'accepted':ok,'requires_disorder':disorder})
   (p/'wan.h3-peers').write_text(json.dumps(observations))
   if ok and 0 in offsets:allowed.add(identity);approved.add(addr)
   return ok
  except Exception as e:
   # Unknown Initial must not silently bypass the emulator.
   observations.append({'peer':addr,'accepted':False,'parse_error':type(e).__name__});return False
 async def setup():
  config=QuicConfiguration(is_client=False,alpn_protocols=H3_ALPN);config.load_cert_chain(p/'cert',p/'key')
  for ip in ('198.51.100.2','198.51.100.3'):
   s=await serve(ip,8444,configuration=config,create_protocol=HTTP);original=s.datagram_received
   def receive(data,addr,original=original):
    if accepts(data,addr):original(data,addr)
   s.datagram_received=receive;servers.append(s)
 def thread():
  asyncio.set_event_loop(loop)
  try:loop.run_until_complete(setup())
  except Exception as e:errors.append(repr(e));ready.set();return
  ready.set();loop.run_forever()
 t=threading.Thread(target=thread,daemon=True);t.start();assert ready.wait(5) and not errors,errors
 def stop():
  def shutdown():
   for s in servers:s.close()
   loop.stop()
  loop.call_soon_threadsafe(shutdown);t.join(timeout=3);assert not t.is_alive()
  (p/'wan.h3-peers').write_text(json.dumps(observations))
 return stop

def client(p):
 results=[]
 for ip,mode in [('198.51.100.2','cold'),('198.51.100.2','cached'),('198.51.100.3','new-ip'),('198.51.100.3','regression')]:
  if mode=='regression':(p/'h3.disorder').touch()
  probe=subprocess.run([str(ROOT/'build/recheck-quic-probe'),'dpi.test',ip,'8444','peer0','0',str(p/'cert')],capture_output=True,text=True,timeout=7)
  rows=[json.loads(line) for line in probe.stdout.splitlines() if line.startswith('{')]
  assert probe.returncode==0 and rows and rows[-1]['certificate_ok'] and rows[-1]['body_ok'] and rows[-1]['body_bytes']==65536,(mode,probe.stdout,probe.stderr)
  results.append({'mode':mode,'ip':ip,**rows[-1]})
 (p/'client.h3-result').write_text(json.dumps(results))
