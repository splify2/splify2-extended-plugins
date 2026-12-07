#!/usr/bin/env python3
"""Private mount + network namespace; only synthetic HTTPS hosts on lo."""
import collections
import json
import os
from pathlib import Path
import signal
import socket
import socketserver
import ssl
import subprocess as sp
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]


def inside(tmp):
    sp.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    Path('/proc/sys/net/netfilter/nf_conntrack_acct').write_text('1\n')
    hosts = tmp / 'hosts'
    hosts.write_text('127.0.0.1 sites.test sites.test. media.test media.test. cdn.test cdn.test. fresh.test fresh.test.\n')
    sp.run(['mount', '--bind', hosts, '/etc/hosts'], check=True)
    cert, key = tmp / 'cert', tmp / 'key'
    sp.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
            '-subj', '/CN=sites.test', '-addext', 'subjectAltName=DNS:sites.test,DNS:media.test,DNS:cdn.test,DNS:fresh.test',
            '-keyout', key, '-out', cert], check=True, capture_output=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    hits = collections.Counter()

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with tls.wrap_socket(self.request, server_side=True) as conn:
                req = b''
                while b'\r\n\r\n' not in req and len(req) < 4096:
                    part = conn.recv(512)
                    if not part:
                        return
                    req += part
                host = req.split(b'\r\nHost: ')[1].split(b'\r\n')[0]
                hits[host] += 1
                # Deterministic scoring: truncate only the sites control. Does not emulate DPI.
                conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n' +
                             (b'x' if host == b'sites.test' and hits[host] == 1 else b'good'))

    with socketserver.ThreadingTCPServer(('127.0.0.1', 443), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        sp.run(['nft', '-f', '-'], text=True, check=True, input='''table inet bgt {
 chain out { type filter hook output priority -150; policy accept;
 meta mark & 0x40000000 != 0 return
 meta mark & 0x1000 != 0 ct mark set 0x1000
 tcp dport 443 ct original packets <= 12 counter queue flags bypass to 321
 tcp sport 443 ct reply packets <= 8 counter queue flags bypass to 321
 }
}''')
        domains = tmp / 'domains'
        domains.write_text('sites sites.test\nyoutube media.test\ncdn cdn.test\n')
        path = tmp / 'path'
        path.write_text('23 lo\n'); path.chmod(0o600)
        panel, child = socket.socketpair()
        launcher = 'import os,sys;os.dup2(int(sys.argv[1]),3,inheritable=True);os.execv(sys.argv[2],sys.argv[2:])'
        args = [sys.executable, '-c', launcher, str(child.fileno()), str(ROOT/'build/steer-dpi-live'),
                '--queue', '321', '--skip-mark', '0x40000000', '--probe-mark', '0x1000', '--learn',
                '--ca', str(cert), '--path-file', str(path), '--preset-domains', str(domains), '--panel-fd3']
        with panel, (tmp/'log').open('w+') as log:
            proc = sp.Popen(args, pass_fds=(child.fileno(),), stdout=log, stderr=sp.STDOUT,
                            env={**os.environ, 'STEER_DPI_TRACE': '64'})
            child.close(); panel.settimeout(4)
            with panel.makefile('rb') as reply:
                def info():
                    panel.sendall(b'I'); line = reply.readline()
                    assert line, (tmp/'log').read_text()
                    return json.loads(line.split(maxsplit=4)[4])
                try:
                    end = time.monotonic() + 55
                    while time.monotonic() < end:
                        state = info()
                        if state['youtube']['at']:
                            break
                        time.sleep(.1)
                    assert not state['running'] and state['sites']['name'] == 'fake-md5+split', state
                    assert state['youtube']['no_bypass'] and state['sites']['ok'] == 1, state
                    assert state['cdn']['no_bypass'] and state['cdn']['freeze_checked'], state
                    # A perfect result skips all remaining profiles in that lane.
                    assert hits == {b'sites.test': 2, b'media.test': 1, b'cdn.test': 1}, hits
                    result = sp.check_output(['curl','-sS','--noproxy','*','--max-time','4','--cacert',str(cert),
                                              '--resolve','fresh.test:443:127.0.0.1','https://fresh.test/'])
                    assert result == b'good' and hits[b'fresh.test'] == 1
                    lines = (tmp/'log').read_text().splitlines()
                    assert any('event=client-mod host=fresh.test recipe=5 ' in x and 'action=modify' in x for x in lines), lines
                    assert not any('event=probe-start' in x for x in lines), lines
                    path.write_text('24 lo\n'); proc.send_signal(signal.SIGHUP)
                    for _ in range(40):
                        if not info()['sites']['at']:
                            break
                        time.sleep(.05)
                    assert info()['youtube']['name'] is None
                    print('bgpick live: independent scores, marked probes, cold first connection and WAN reset passed')
                finally:
                    proc.terminate(); proc.wait(4)
                    server.shutdown()


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--inside':
        # Never change host mounts or network even on accidental direct invocation.
        for ns, parent in zip(('net', 'mnt'), sys.argv[2].split(','), strict=True):
            if (os.readlink('/proc/self/ns/'+ns) == parent or
                    os.readlink(f'/proc/{os.getppid()}/ns/'+ns) != parent):
                sys.exit('refusing to run outside private namespaces')
        inside(Path(sys.argv[3]))
    else:
        cmd = ['unshare','--mount','--net','--propagation','private']
        pre = sp.run(cmd+['true'],capture_output=True,text=True)
        if pre.returncode:
            print('SKIP: private mount/network namespace unavailable:',pre.stderr.strip()); sys.exit(77)
        ids = ','.join(os.readlink('/proc/self/ns/'+ns) for ns in ('net','mnt'))
        with tempfile.TemporaryDirectory(prefix='bgpick-ns-') as d:
            sp.run(cmd+[sys.executable,__file__,'--inside',ids,d],check=True,timeout=70)
