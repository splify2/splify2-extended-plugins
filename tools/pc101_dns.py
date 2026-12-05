#!/usr/bin/env python3
"""Server pilot DNS: geoblock -> existing fake-IP DNS, others -> real resolver.
This is a lab adapter, not part of the router C runtime.
"""
import concurrent.futures
import json
from pathlib import Path
import selectors
import socket
import struct
import threading
import time

GEO=Path('/var/lib/betternet/lists/itdoginfo_geoblock.json')
slots=threading.BoundedSemaphore(16)
pool=concurrent.futures.ThreadPoolExecutor(max_workers=8)
geodomains=set()
# Temporary pilot fallback for observed ECH stalls, restricted to this CDN.
# Native router integration needs ECH-aware control probes instead.
ECH_FALLBACK_HOSTS={"cdn.discordapp.com"}
def reload_geo():
    global geodomains
    r=json.loads(GEO.read_text());domains={d.lower().rstrip('.') for rule in r['rules'] for d in rule.get('domain_suffix',[])}
    if not domains:raise RuntimeError('empty geoblock list')
    geodomains=domains
reload_geo()

def question(packet):
    if len(packet)<12 or struct.unpack_from('!H',packet,4)[0]!=1:raise ValueError('invalid question count')
    off=12;labels=[]
    while True:
        if off>=len(packet):raise ValueError('short name')
        n=packet[off];off+=1
        if not n:break
        if n>63 or off+n>len(packet):raise ValueError('unsupported compressed question')
        labels.append(packet[off:off+n].decode('ascii').lower());off+=n
    if off+4>len(packet):raise ValueError('short question')
    return '.'.join(labels),struct.unpack_from('!H',packet,off)[0],off+4

def suffix(name,domains):
    while name:
        if name in domains:return True
        name=name.partition('.')[2]
    return False

def read_exact(connection,n):
    data=b''
    while len(data)<n:
        chunk=connection.recv(n-len(data))
        if not chunk:raise ValueError('truncated TCP DNS')
        data+=chunk
    return data

def resolve(packet,tcp):
    name,kind,end=question(packet)
    private=name=='ad.yo1nk.app' or name.endswith('.ad.yo1nk.app')
    geo=suffix(name,geodomains)
    if not geo and not private and (kind==28 or (kind in (64,65) and name in ECH_FALLBACK_HOSTS)):
        return struct.pack('!HHHHHH',int.from_bytes(packet[:2],'big'),0x8180,1,0,0,0)+packet[12:end]
    port=5335 if private else 1053 if geo else 5354
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as upstream:
        upstream.settimeout(3)
        if tcp:
            upstream.connect(('127.0.0.1',port));upstream.sendall(struct.pack('!H',len(packet))+packet)
            response=read_exact(upstream,struct.unpack('!H',read_exact(upstream,2))[0])
        else:
            upstream.connect(('127.0.0.1',port));upstream.send(packet);response=upstream.recv(65535)
        if response[:2]!=packet[:2]:raise ValueError('response ID mismatch')
        return response

def udp_job(listener,packet,peer):
    try:listener.sendto(resolve(packet,False),peer)
    except (OSError,ValueError):pass
    finally:slots.release()

def tcp_job(connection):
    try:
        with connection:
            connection.settimeout(3);n=struct.unpack('!H',read_exact(connection,2))[0]
            if not 12<=n<=4096:return
            response=resolve(read_exact(connection,n),True);connection.sendall(struct.pack('!H',len(response))+response)
    except (OSError,ValueError):pass
    finally:slots.release()

if __name__=='__main__':
    selector=selectors.DefaultSelector()
    udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);udp.bind(('10.8.1.2',5355));selector.register(udp,selectors.EVENT_READ,False)
    tcp=socket.socket(socket.AF_INET,socket.SOCK_STREAM);tcp.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);tcp.bind(('10.8.1.2',5355));tcp.listen(16);selector.register(tcp,selectors.EVENT_READ,True)
    print('pc101 DNS ready; geoblock domains='+str(len(geodomains)),flush=True)
    refreshed=time.monotonic()
    while True:
        for key,_ in selector.select(1):
            if key.data:
                connection,_=key.fileobj.accept()
                if slots.acquire(False):pool.submit(tcp_job,connection)
                else:connection.close()
            else:
                packet,peer=key.fileobj.recvfrom(4096)
                if slots.acquire(False):pool.submit(udp_job,key.fileobj,packet,peer)
        if time.monotonic()-refreshed>=60:
            try:reload_geo()
            except (OSError,ValueError,RuntimeError):pass
            refreshed=time.monotonic()
