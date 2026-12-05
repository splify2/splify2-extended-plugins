#!/usr/bin/env python3
"""Native ctnetlink port migration, stale-ID refusal and restore, isolated."""
import argparse,json,socket,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def inside():
 subprocess.run(['ip','link','set','lo','up'],check=True)
 Path('/proc/sys/net/netfilter/nf_conntrack_acct').write_text('1\n')
 subprocess.run(['nft','-f','-'],input='''table inet recheck_nat {
 chain account { type filter hook output priority 0; policy accept; ct state new counter; }
 chain pre { type nat hook prerouting priority -100; policy accept; }
 chain local { type nat hook output priority -100; policy accept; }
 chain post { type nat hook postrouting priority 100; policy accept; }
}''',text=True,check=True)
 server=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);server.bind(('127.0.0.2',8443));server.settimeout(1)
 measurements={}
 try:
  for index,mode in enumerate(['stale','cancel','bulk','migrate']):
   original=44444+index;external=55555+index
   client=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);client.bind(('127.0.0.1',original));client.settimeout(1)
   # Reply is inverted ORIGINAL; the NAT attr sets the translated reply port.
   command=['conntrack','-I','-p','udp','--orig-src','127.0.0.1','--orig-dst','127.0.0.2','--orig-port-src',str(original),'--orig-port-dst','8443','--reply-src','127.0.0.2','--reply-dst','127.0.0.1','--reply-port-src','8443','--reply-port-dst',str(original),'--src-nat',f'127.0.0.1:{external}','--timeout','30']
   subprocess.run(command,check=True,capture_output=True)
   client.sendto(b'first',('127.0.0.2',8443));data,peer=server.recvfrom(128)
   assert peer==('127.0.0.1',external)
   args=[str(ROOT/'build/recheck-ct-probe'),'127.0.0.1',str(original),'127.0.0.2','8443','127.0.0.1',str(external)]
   if mode=='bulk':
    server.sendto(b'x'*10000,peer);assert len(client.recvfrom(20000)[0])==10000
   if mode!='migrate':args.append(mode)
   p=subprocess.run(args,capture_output=True,text=True,timeout=2)
   assert p.returncode==0,(p.stdout,p.stderr)
   result=json.loads(p.stdout)
   assert result['done']
   client.sendto(b'second',('127.0.0.2',8443));data,after=server.recvfrom(128)
   if mode=='migrate':
    assert result['migrated'] and after[1]==result['port'] and after[1]!=external,result
   else:
    assert not result['migrated'] and after[1]==external,result
    assert result['restored']==(1 if mode=='cancel' else 0),result
   server.sendto(b'echo:'+data,after)
   assert client.recvfrom(128)[0]==b'echo:second' # original socket and port retained
   measurements[mode]=result;client.close()
  print(json.dumps({'namespace':'passed','original_socket_preserved':True,'kernel_translates_future_packets':True,'cases':measurements},indent=2))
 finally:server.close()
if __name__=='__main__':
 parser=argparse.ArgumentParser();parser.add_argument('--inside',action='store_true');args=parser.parse_args()
 if args.inside:inside()
 else:
  p=subprocess.run(['sudo','-n','unshare','--net',sys.executable,str(Path(__file__).resolve()),'--inside'],capture_output=True,text=True)
  sys.stdout.write(p.stdout);sys.stderr.write(p.stderr);sys.exit(p.returncode)
