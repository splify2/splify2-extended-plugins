#!/usr/bin/env python3
"""Bounded idempotent TLS/HTTP probes on exact endpoints; no proxy env or DNS.
Requires CAP_NET_ADMIN for SO_MARK and binding a selected interface.
"""
import argparse
import concurrent.futures
import ipaddress
import json
from pathlib import Path
import socket
import ssl
import time


def probe(target, interface, mark=0, timeout=3):
    started=time.monotonic();result={'host':target['host'],'ip':target['ip'],'port':target.get('port',443),
                                    'path':target.get('path','/'),'interface':interface,'mark':mark}
    ctx=ssl.create_default_context();ctx.set_alpn_protocols(['http/1.1'])
    family=socket.AF_INET6 if ipaddress.ip_address(target['ip']).version==6 else socket.AF_INET
    raw=socket.socket(family,socket.SOCK_STREAM);connection=raw
    try:
        if interface:raw.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,interface.encode()+b'\0')
        if mark:raw.setsockopt(socket.SOL_SOCKET,socket.SO_MARK,mark)
        raw.settimeout(timeout);stage='connect';raw.connect((target['ip'],target.get('port',443)))
        result['connect_ms']=round((time.monotonic()-started)*1000,2)
        stage='tls';connection=ctx.wrap_socket(raw,server_hostname=target['host'])
        result['tls_ms']=round((time.monotonic()-started)*1000,2);result['tls_version']=connection.version()
        stage='http';path=target.get('path','/')
        if any(c in path+target['host'] for c in '\r\n'):raise ValueError('invalid request fields')
        connection.sendall(f"GET {path} HTTP/1.1\r\nHost: {target['host']}\r\nRange: bytes=0-65535\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n".encode('ascii'))
        header=b'';body_bytes=0;headers_done=False;deadline=time.monotonic()+timeout
        while body_bytes<65536 and time.monotonic()<deadline:
            connection.settimeout(max(.05,deadline-time.monotonic()))
            chunk=connection.recv(min(4096,65536-body_bytes))
            if not chunk:break
            if not headers_done:
                header+=chunk
                if b'\r\n\r\n' in header:
                    head,body=header.split(b'\r\n\r\n',1);body_bytes=len(body);headers_done=True
                    result['header_bytes']=len(head)+4
                    result['status']=head.split(b'\r\n',1)[0].decode('ascii',errors='replace')
                    result['headers']={line.split(b':',1)[0].decode('ascii',errors='replace').lower():line.split(b':',1)[1].decode('ascii',errors='replace').strip()
                                       for line in head.split(b'\r\n')[1:] if b':' in line and line.split(b':',1)[0].lower() in (b'content-length',b'content-range',b'content-type',b'transfer-encoding')}
                elif len(header)>8192:raise ValueError('headers too large')
            else:body_bytes+=len(chunk)
        result['body_bytes']=body_bytes;result['headers_ok']=headers_done;result['outcome']='http-response' if headers_done else 'no-http-response'
    except Exception as error:
        result['outcome']=stage+'-'+type(error).__name__;result['error']=str(error)[:200]
        if stage=='http':result['body_bytes']=body_bytes
    finally:
        connection.close()
    result['elapsed_ms']=round((time.monotonic()-started)*1000,2)
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('targets',type=Path);p.add_argument('--interface',required=True)
    p.add_argument('--alternate');p.add_argument('--mark',type=lambda s:int(s,0),default=0)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    tasks=[(target,interface) for target in json.loads(a.targets.read_text()) for interface in [a.interface]+([a.alternate] if a.alternate else [])]
    def run(task):return probe(task[0],task[1],a.mark)
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:rows=list(pool.map(run,tasks))
    a.output.write_text(json.dumps(rows,indent=2)+'\n')
    for row in rows:print(json.dumps({k:v for k,v in row.items() if k not in ('headers','error')}))
