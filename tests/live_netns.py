#!/usr/bin/env python3
"""Run real NFQUEUE/TLS tests inside an otherwise empty network namespace.
The outer process remains unprivileged; sudo is used only for unshare --net.
No host firewall, interface, routing or sysctl is changed.
"""
import argparse
import fcntl
import json
import os
from pathlib import Path
import signal
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]


def events(text, name):
    prefix = f'event={name} '
    return [dict(field.split('=', 1) for field in line[len(prefix):].split() if '=' in field)
            for line in text.splitlines() if line.startswith(prefix)]


def picked(text, event='confirmed', reason=11, status=200, body_bytes=65536):
    winners = events(text, event)
    assert len(winners) == 1, text
    winner = winners[0]
    assert any(all(row[key] == winner[key] for key in ('ms', 'host', 'ip', 'port', 'recipe')) and
               (int(row['reason']), int(row['status']), int(row['bytes'])) == (reason, status, body_bytes)
               for row in events(text, 'probe-evidence')), text
    return winner


def warm_decision(text, recipe, client_started_ms):
    starts = events(text, 'probe-start')
    assert starts and starts[0]['recipe'] == recipe, 'cached interaction omitted from re-test: ' + text
    assert not events(text, 'warm-escalated'), 'warm search escalated before recovery: ' + text
    winner = picked(text)
    target_keys = ('host', 'ip', 'port')
    assert all(starts[0][key] == winner[key] for key in target_keys), text
    resets = events(text, 'client-reset')
    assert any(all(reset[key] == winner[key] for key in target_keys)
               and reset['ms'] == winner['ms'] for reset in resets), text
    # Both processes use CLOCK_MONOTONIC on Linux. Start before launching
    # curl, not at tls-silent/probe-start: detection counts against 700 ms.
    elapsed = int(winner['ms']) - client_started_ms
    assert 0 <= elapsed <= 700, 'warm TCP decision exceeded budget: ' + text
    return elapsed


def volume_cutoff(binary, tmp, tls, cert):
    """Deliver 18 KiB, then blackhole the tail (including retransmissions)."""
    rules = '''table inet dpi_volume {
 set blocked_ports { type inet_service; flags timeout; timeout 30s; }
 chain queues { type filter hook output priority -150; policy accept;
  meta mark & 0x40000000 != 0 return
  tcp dport 8446 meta mark & 0x01000000 != 0 ct mark set ct mark | 0x01000000
  tcp dport 8446 ct original packets 1-12 queue flags bypass to 321
  tcp sport 8446 ct reply packets 1-8 queue flags bypass to 321
  tcp dport 8446 ct original packets 13-65 ct mark & 0x01000000 == 0 queue flags bypass to 322
  tcp sport 8446 ct reply packets 9-65 ct mark & 0x01000000 == 0 queue flags bypass to 322
 }
 chain cut { type filter hook output priority 0; policy accept;
  tcp sport 8446 tcp dport @blocked_ports counter drop
 }
}'''
    prefix = 18 * 1024
    status = {'mode': 'idle'}

    class Peer(socketserver.BaseRequestHandler):
        def handle(self):
            mode = status['mode']
            try:
                self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                self.request.settimeout(8)
                with tls.wrap_socket(self.request, server_side=True) as stream:
                    request = b''
                    while b'\r\n\r\n' not in request:
                        chunk = stream.recv(4096)
                        if not chunk:
                            return
                        request += chunk
                    is_probe = request.startswith(b'GET /proof ')
                    length = 65536 if mode == 'cut' else prefix
                    stream.sendall(f'HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n'.encode())
                    for _ in range(12):
                        stream.sendall(b'x' * (prefix // 12))
                        time.sleep(.007)
                    if mode == 'cut':
                        time.sleep(.1)  # let the client ACK the complete prefix
                        subprocess.run(['nft','add','element','inet','dpi_volume','blocked_ports',
                                        '{',str(self.client_address[1]),'}'],check=True,capture_output=True)
                        stream.sendall(b'x' * 1460)  # TCP retransmits this segment on its own
                    time.sleep(7 if not is_probe else 5)
            except OSError:
                pass

    class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
        daemon_threads = True
        allow_reuse_address = True

    log = tmp/'volume.log'
    subprocess.run(['nft','-f','-'],input=rules,text=True,check=True)
    with Server(('127.0.0.1',8446),Peer) as server, log.open('w') as output:
        threading.Thread(target=server.serve_forever,daemon=True).start()
        proc = subprocess.Popen([str(binary),'--queue','321','--watch-queue','322','--skip-mark','0x40000000',
                                 '--probe-mark','0x01000000','--interface','lo','--ca',str(cert),'--learn',
                                 '--watch-active','--probe-resource','https://dpi.test:8446/proof'],
                                stdout=output,stderr=subprocess.STDOUT)
        try:
            end = time.monotonic() + 3
            while 'event=ready ' not in log.read_text():
                assert time.monotonic() < end and proc.poll() is None,log.read_text()
                time.sleep(.02)
            context = ssl.create_default_context(cafile=str(cert))

            def client():
                raw = socket.create_connection(('127.0.0.1',8446),timeout=7)
                stream = context.wrap_socket(raw,server_hostname='dpi.test')
                stream.sendall(b'GET / HTTP/1.1\r\nHost: dpi.test\r\n\r\n')
                data = b''
                while len(data.partition(b'\r\n\r\n')[2]) < prefix:
                    chunk = stream.recv(4096)
                    assert chunk, data
                    data += chunk
                assert data.partition(b'\r\n\r\n')[2] == b'x'*prefix
                return stream

            # First exercise the real loss, so a preceding inconclusive
            # control cannot put this exact target on cooldown.
            status['mode']='cut'
            with client():
                end = time.monotonic()+14
                while 'event=tcp-1620-no-bypass ' not in log.read_text():
                    assert time.monotonic()<end and proc.poll() is None,log.read_text()
                    time.sleep(.02)
            text = log.read_text()
            detected = [s for s in text.splitlines() if s.startswith('event=tcp-1620 ')]
            assert len(detected)==1 and 'direction=download' in detected[0],text
            seen = int(detected[0].split('bytes=')[1].split()[0])
            assert prefix <= seen <= 24*1024,text
            no_bypass = picked(text, 'tcp-1620-no-bypass', reason=13, body_bytes=prefix)
            assert no_bypass['recipe'] == '0' and events(text, 'direct-failed'),text
            assert not any(events(text, event) for event in
                           ('confirmed', 'tcp-1620-confirmed', 'client-reset')),text
            status['mode']='idle'
            with client():
                time.sleep(2.5)
            assert log.read_text().count('event=tcp-1620 ')==1,log.read_text()
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=3)
            server.shutdown()
    subprocess.run(['nft','delete','table','inet','dpi_volume'],check=True)
    return {'prefix_body_bytes':prefix,'acked_tcp_bytes':seen,'no_bypass':True}


def inside(binary):
    subprocess.run(['ip','link','set','lo','up'],check=True)
    # Namespace-local conntrack accounting, not a host setting.
    Path('/proc/sys/net/netfilter/nf_conntrack_acct').write_text('1\n')
    with tempfile.TemporaryDirectory(prefix='steer-dpi-netns-') as directory:
        tmp=Path(directory)
        cert=tmp/'cert.pem';key=tmp/'key.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                        '-subj','/CN=dpi.test','-addext','subjectAltName=DNS:dpi.test,DNS:*.cdn.test,DNS:*.googlevideo.com,DNS:*.pa.test,DNS:*.pb.test,DNS:*.pc.test,DNS:*.pd.test',
                        '-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
        mode={"bytes":65536,"advertised":65536,"stall":0,"chunked":False,"padding":0,"status":200}
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key)
        volume_result=volume_cutoff(binary,tmp,tls,cert)
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    self.request.settimeout(10)
                    if mode.get('handshake_delay'):time.sleep(mode['handshake_delay'])
                    with tls.wrap_socket(self.request,server_side=True) as connection:
                        request=b''
                        while b'\r\n\r\n' not in request and len(request)<4096:
                            chunk=connection.recv(1024)
                            if not chunk:return
                            request+=chunk
                        body=b'x'*mode['bytes']
                        status=mode['status']
                        advertised=mode['advertised']
                        if mode['chunked']:
                            header=b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n'
                            body=f"{len(body):x}\r\n".encode()+body+b'\r\n0\r\n\r\n'
                        else:header=f"HTTP/1.1 {status} Test\r\nContent-Length: {advertised}\r\nConnection: close\r\n\r\n".encode()
                        if mode['padding']:header=header[:-2]+b'X-Padding: '+b'p'*mode['padding']+b'\r\n\r\n'
                        connection.sendall(header+body)
                        if mode['stall']:time.sleep(mode['stall'])
                except (OSError,ssl.SSLError):
                    pass
        class Server(socketserver.ThreadingMixIn,socketserver.TCPServer):
            allow_reuse_address=True;daemon_threads=True
        class Server6(Server):
            address_family=socket.AF_INET6
        with Server(('127.0.0.1',8443),Handler) as server, Server(('127.0.1.1',8443),Handler) as server_other, Server6(('::1',8444),Handler) as server6:
            threading.Thread(target=server_other.serve_forever,daemon=True).start()
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            threading.Thread(target=server6.serve_forever,daemon=True).start()
            nft='''table inet dpi_test {
 chain queue_out { type filter hook output priority -150; policy accept;
  meta mark & 0x40000000 != 0 return
  ip daddr 127.0.0.1 tcp dport 8443 ct original packets <= 12 queue flags bypass to 321
  ip saddr 127.0.0.1 tcp sport 8443 ct reply packets <= 8 queue flags bypass to 321
  ip daddr 127.0.1.1 tcp dport 8443 ct original packets <= 12 queue flags bypass to 321
  ip saddr 127.0.1.1 tcp sport 8443 ct reply packets <= 8 queue flags bypass to 321
  ip6 daddr ::1 tcp dport 8444 ct original packets <= 12 queue flags bypass to 321
  ip6 saddr ::1 tcp sport 8444 ct reply packets <= 8 queue flags bypass to 321
 }
 chain emulate_dpi { type filter hook output priority 0; policy accept;
  ip daddr 127.0.0.1 tcp dport 8443 ip length > 300 @th,256,8 0x16 counter drop
  ip daddr 127.0.1.1 tcp dport 8443 ip length > 300 @th,256,8 0x16 counter drop
 }
}'''
            applied=subprocess.run(['nft','-f','-'],input=nft,text=True,capture_output=True)
            if applied.returncode:raise RuntimeError(applied.stderr)
            logs=[];measurements={}
            base=[str(binary),'--preset-hours','0','--queue','321','--skip-mark','0x40000000',
                  '--probe-mark','0x01000000','--probe-route-mark','0x00100000','--interface','lo','--ca',str(cert)]
            state=tmp/'cache'
            log=tmp/'live.log';proc=None;output=None
            def start(extra,environment=None):
                nonlocal proc,output
                output=log.open('w')
                proc=subprocess.Popen(base+extra,stdout=output,stderr=subprocess.STDOUT,env={**os.environ,'STEER_DPI_TRACE':'128',**(environment or {})})
                wait('event=ready ',3)
            def wait(marker,timeout):
                end=time.monotonic()+timeout
                while time.monotonic()<end:
                    text=log.read_text()
                    if marker in text:return text
                    if proc.poll() is not None:raise RuntimeError('live daemon exited: '+text)
                    time.sleep(.02)
                raise RuntimeError('missing '+marker+': '+log.read_text())
            def stop_daemon():
                nonlocal proc,output
                if proc and proc.poll() is None:proc.send_signal(signal.SIGTERM);proc.wait(timeout=3)
                if output:output.close()
                if proc and proc.returncode:raise RuntimeError('daemon failed: '+log.read_text())
                if log.exists():logs.append(log.read_text())
                proc=None;output=None
            def curl(host='dpi.test',timeout='3',insecure=False,path='/'):
                command=['curl','--noproxy','*','--resolve',host+':8443:127.0.0.1',
                         '--max-time',timeout,'-sS','https://'+host+':8443'+path]
                command+=['--insecure'] if insecure else ['--cacert',str(cert)]
                return subprocess.run(command,capture_output=True)
            def fragmented_tls(early_sni=False):
                context=ssl.create_default_context(cafile=str(cert));incoming=ssl.MemoryBIO();outgoing=ssl.MemoryBIO()
                connection=context.wrap_bio(incoming,outgoing,server_side=False,server_hostname='dpi.test')
                with socket.socket() as transport:
                    transport.settimeout(3);transport.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1);transport.connect(('127.0.0.1',8443))
                    try:connection.do_handshake()
                    except ssl.SSLWantReadError:pass
                    hello=outgoing.read();cut=hello.find(b'dpi.test')-2
                    if early_sni:cut=max(hello.find(b'dpi.test')+len(b'dpi.test')+8,300)
                    if cut<43 or cut>=len(hello):raise RuntimeError('unexpected ClientHello layout')
                    def notsent():
                        # Linux SIOCOUTQNSD: write_seq - snd_nxt, not the unacked byte count.
                        try:return struct.unpack('=i',fcntl.ioctl(transport,0x894B,b'\0'*4))[0]
                        except OSError:return None
                    def autocorks():
                        # Network-namespace-wide, so use only as corroborating evidence.
                        try:
                            rows=Path('/proc/net/netstat').read_text().splitlines()
                            for head,values in zip(rows,rows[1:]):
                                if head.startswith('TcpExt:') and values.startswith('TcpExt:'):
                                    return int(values.split()[head.split().index('TCPAutoCorking')])
                        except (OSError,ValueError,IndexError):pass
                        return None
                    cork_before=autocorks()
                    transport.sendall(hello[:cut]);first_notsent=notsent()
                    time.sleep(.003);transport.sendall(hello[cut:])
                    writes={'sport':transport.getsockname()[1],'first_bytes':cut,'second_bytes':len(hello)-cut,
                            'first_notsent':first_notsent,'second_notsent':notsent()}
                    cork_after=autocorks()
                    writes['tcp_autocork_delta']=None if None in (cork_before,cork_after) else cork_after-cork_before
                    measurements.setdefault('fragmented_socket_writes',[]).append(writes)
                    def flush():
                        while outgoing.pending:transport.sendall(outgoing.read())
                    while True:
                        try:connection.do_handshake();flush();break
                        except ssl.SSLWantReadError:
                            flush();data=transport.recv(8192)
                            if not data:raise RuntimeError('TLS EOF')
                            incoming.write(data)
                        except ssl.SSLWantWriteError:flush()
                    connection.write(b'GET / HTTP/1.1\r\nHost: dpi.test\r\nConnection: close\r\n\r\n');flush()
                    response=b''
                    while True:
                        try:
                            response+=connection.read(32768)
                            if b'\r\n\r\n' in response and len(response.split(b'\r\n\r\n',1)[1])>=65536:break
                        except ssl.SSLWantReadError:
                            flush();data=transport.recv(8192)
                            if not data:raise RuntimeError('body EOF')
                            incoming.write(data)
                    if response.split(b'\r\n\r\n',1)[1]!=b'x'*65536:raise RuntimeError('fragmented payload corrupted')
            try:
                # Start from an actual failing client flow, without a synthetic seed event.
                start(['--learn','--state',str(state)])
                initial=subprocess.Popen(['curl','--noproxy','*','--resolve','dpi.test:8443:127.0.0.1',
                                          '--cacert',str(cert),'--max-time','8','--retry','2','--retry-all-errors','--retry-delay','0','-sS','https://dpi.test:8443/'],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
                picked(wait('event=confirmed ',12))
                wait('event=client-reset ',3)
                body,error=initial.communicate(timeout=9)
                if initial.returncode or body!=b'x'*65536:raise RuntimeError('original client did not recover: '+error.decode())
                before=time.monotonic();cached=curl();measurements['cached_full_exchange_ms']=round((time.monotonic()-before)*1000,2)
                if cached.returncode or cached.stdout!=b'x'*65536:raise RuntimeError('cached path failed')
                stop_daemon()
                expired=tmp/'expired-cache'
                lines=[line if not line.startswith('E ') else ' '.join(['E','0']+line.split()[2:])
                       for line in state.read_text().splitlines()]
                expired_checkpoint='\n'.join(lines)+'\n'
                expired.write_text(expired_checkpoint)
                start(['--learn','--state',str(expired)])
                before=time.monotonic();restored_trial=curl()
                measurements['retained_tcp_first_flow_ms']=round((time.monotonic()-before)*1000,2)
                if restored_trial.returncode or restored_trial.stdout!=b'x'*65536:raise RuntimeError('expired exact experience failed first flow')
                wait('event=tcp-retained-prior-progress ',2)
                if 'event=probe-start ' in log.read_text():raise RuntimeError('retained handshake unnecessarily waited for control')
                if measurements['retained_tcp_first_flow_ms']>700:raise RuntimeError('retained first flow exceeded warm budget')
                stop_daemon()
                # The SNI is readable in piece one: transform it before any hold,
                # even if the kernel would not deliver piece two before a verdict.
                expired.write_text(expired_checkpoint)
                start(['--learn','--state',str(expired)])
                before=time.monotonic()
                try:
                    fragmented_tls(early_sni=True)
                except (OSError,RuntimeError) as error:
                    raise RuntimeError('fragmented retained trial failed:\n'+json.dumps(measurements.get('fragmented_socket_writes',[]))+'\n'+log.read_text()) from error
                measurements['retained_fragmented_tcp_ms']=round((time.monotonic()-before)*1000,2)
                wait('event=tcp-retained-prior-progress ',2);wait('event=client-prefix-mod ',2)
                assert 'phase=prefix ' in wait('event=client-hello-continuation ',2),log.read_text()
                if 'event=probe-start ' in log.read_text():raise RuntimeError('fragmented retained trial waited for control')
                stop_daemon()
                # A cached explicit recipe has a hash ID outside the base
                # pool. A regression must still re-test that exact winner
                # first, even when all ten base candidate slots are occupied.
                start(['--learn','--seed-host','dpi.test','--seed-ip','127.0.0.1',
                       '--seed-port','8443','--mods','fake:md5+ts'])
                recipe=events(wait('event=explicit-modifications ',2),'explicit-modifications')[0]['recipe']
                client_started_ms=time.monotonic_ns()//1_000_000
                retry=subprocess.Popen(['curl','--noproxy','*','--resolve','dpi.test:8443:127.0.0.1',
                                        '--cacert',str(cert),'--max-time','3','-sS','https://dpi.test:8443/'],
                                       stdout=subprocess.PIPE,stderr=subprocess.PIPE)
                try:
                    trace=wait('event=client-reset ',2)
                    measurements['warm_regression_decision_ms']=warm_decision(trace,recipe,client_started_ms)
                finally:
                    retry.communicate(timeout=4)
                    stop_daemon()
                # The real client negotiates without TCP timestamps. Turn
                # timestamps on only after its connect, so newly opened Linux
                # control sockets have a capability the client does not.
                start(['--learn','--seed-host','dpi.test','--seed-ip','127.0.0.1',
                       '--seed-port','8443','--mods','fake:ts,split'])
                unavailable=events(wait('event=explicit-modifications ',2),'explicit-modifications')[0]['recipe']
                timestamps=Path('/proc/sys/net/ipv4/tcp_timestamps')
                context=ssl.create_default_context(cafile=str(cert));incoming=ssl.MemoryBIO();outgoing=ssl.MemoryBIO()
                client=context.wrap_bio(incoming,outgoing,server_side=False,server_hostname='dpi.test')
                try:client.do_handshake()
                except ssl.SSLWantReadError:pass
                try:
                    timestamps.write_text('0\n')
                    with socket.socket() as transport:
                        transport.settimeout(2);transport.connect(('127.0.0.1',8443));timestamps.write_text('1\n')
                        transport.sendall(outgoing.read())
                        trace=wait('event=confirmed ',3);picked(trace)
                        assert any(row['recipe']==unavailable for row in events(trace,'client-modification-inapplicable')),trace
                        assert all(row['recipe']!=unavailable for row in events(trace,'probe-start')),trace
                    timestamps.write_text('0\n');response=curl()
                    if response.returncode or response.stdout!=b'x'*65536:raise RuntimeError('replacement failed without timestamps')
                finally:
                    timestamps.write_text('1\n');stop_daemon()
                # A different name on the same address must remain untouched.
                start(['--state',str(state)])
                wait('event=state-loaded entries=1',2)
                before=time.monotonic();restored=curl();measurements['restored_full_exchange_ms']=round((time.monotonic()-before)*1000,2)
                if restored.returncode or restored.stdout!=b'x'*65536:raise RuntimeError('persisted cache failed')
                collateral=curl('other.test','.6',True)
                if not collateral.returncode:raise RuntimeError('exact SNI scope was widened')
                stop_daemon()
                cached_state_bytes=state.read_bytes()
                start(['--state',str(state),'--epoch','2'])
                wait('event=state-loaded entries=0',2)
                if not curl(timeout='.6').returncode:raise RuntimeError('old path epoch incorrectly applied')
                stop_daemon()
                # Change path in the SAME process: old leases and in-flight
                # state must disappear, without changing prefix/watch queues.
                path_file=tmp/'path';path_state=tmp/'path-cache'
                path_file.write_text('1 lo\n');path_file.chmod(0o600);path_state.write_bytes(cached_state_bytes)
                start(['--learn','--state',str(path_state),'--path-file',str(path_file)])
                process_id=proc.pid
                assert not curl().returncode
                path_file.write_text('2 missing_iface\n');proc.send_signal(signal.SIGHUP)
                wait('event=path-rejected',2);assert not curl().returncode
                path_file.write_text('1 -\n');proc.send_signal(signal.SIGHUP)
                wait('event=path-rejected epoch=1',2);assert not curl().returncode
                path_file.write_text('2 lo\n');before=time.monotonic();proc.send_signal(signal.SIGHUP)
                wait('event=path-changed epoch=2 interface=lo',2)
                measurements['path_signal_apply_ms']=round((time.monotonic()-before)*1000,2)
                assert proc.pid==process_id and proc.poll() is None
                request=subprocess.run(['curl','--noproxy','*','--resolve','dpi.test:8443:127.0.0.1',
                                        '--cacert',str(cert),'--max-time','8','--retry','2','--retry-all-errors','--retry-delay','0',
                                        '-sS','https://dpi.test:8443/'],capture_output=True,timeout=12)
                assert request.returncode==0 and request.stdout==b'x'*65536,(request.stderr,log.read_text())
                changed=log.read_text().split('event=path-changed epoch=2',1)[1]
                assert 'event=direct-failed' in changed and 'event=client-reset' in changed,changed
                # On a different /24, a baseline still waiting for TLS must be cancelled before
                # any late result can teach a winner for the new path.
                mode['handshake_delay']=2;offset=len(log.read_text())
                cancelled_request=subprocess.Popen(['curl','--noproxy','*','--resolve','late.cdn.test:8443:127.0.1.1',
                                                    '--cacert',str(cert),'--max-time','2','-sS','https://late.cdn.test:8443/'],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
                until=time.monotonic()+2
                while not any(row['host']=='late.cdn.test' for row in events(log.read_text()[offset:], 'tls-silent')):
                    assert time.monotonic()<until,log.read_text()
                    time.sleep(.01)
                path_file.write_text('3 lo\n');proc.send_signal(signal.SIGHUP)
                trace=wait('event=path-changed epoch=3 interface=lo',2)
                line=trace.split('event=path-changed epoch=3',1)[1].splitlines()[0]
                assert int(line.split('cancelled_probes=',1)[1])>0,line
                mode['handshake_delay']=0;cancelled_request.communicate(timeout=3)
                changed=log.read_text().split('event=path-changed epoch=3',1)[1]
                assert not any(events(changed, event) for event in ('confirmed', 'switch-provisional')),changed
                stop_daemon()
                # Real kernel TCP reception must tolerate each invalid fake and reconstruct split payload.
                subprocess.run(['nft','flush','chain','inet','dpi_test','emulate_dpi'],check=True,capture_output=True)
                rejected=tmp/'invalid-cache';rejected.write_text('DPI99 broken\n')
                start(['--state',str(rejected),'--seed-host','dpi.test','--seed-ip','127.0.0.1','--seed-port','8443','--mods','split'])
                wait('event=state-rejected',2)
                response=curl()
                if response.returncode or response.stdout!=b'x'*65536:raise RuntimeError('invalid checkpoint killed live engine')
                stop_daemon()
                fragmented_held_cases=0
                for modification in ('disorder','fake:md5,split','fake:md5,disorder','fake:ts,split','hostfake:md5','hostfake:md5:ozon'):
                    start(['--seed-host','dpi.test','--seed-ip','127.0.0.1','--seed-port','8443','--mods',modification])
                    try:
                        fragmented_tls()
                        text=wait('event=client-hello-continuation ',2)
                        # Late SNI: either all original bytes were held and replaced
                        # or the original stream was released intact (DPI rule off).
                        assert 'event=client-held-mod ' in text or (
                            'event=client-held-timeout ' in text and 'phase=after-timeout ' in text),text
                        fragmented_held_cases+=int('event=client-held-mod ' in text)
                    except (OSError,RuntimeError,AssertionError) as error:
                        raise RuntimeError(f'fragmented {modification} failed:\n'+json.dumps(measurements.get('fragmented_socket_writes',[]))+'\n'+log.read_text()) from error
                    stop_daemon()
                mods=['split','disorder','fake:md5','fake:badseq','fake:badsum','fake:ts','fake:md5,split','fake:md5,disorder','fake:ts,split','split:ovl1','split:stun681','disorder:ovl1','hostfake:md5','hostfake:md5:ozon','fake:md5,hostfake:md5:ozon','fake:ts,hostfake:md5:ozon','fake:md5+ts,disorder','fake:badseq+badsum,split']
                for modification in mods:
                    start(['--seed-host','dpi.test','--seed-ip','127.0.0.1','--seed-port','8443','--mods',modification])
                    response=curl()
                    if response.returncode or response.stdout!=b'x'*65536:
                        raise RuntimeError('native modification failed '+modification+': '+response.stderr.decode())
                    stop_daemon()
                    if 'modified=0 ' in logs[-1]:raise RuntimeError('modification was configured but never applied: '+modification)
                start(['--seed-host','dpi.test','--seed-ip','::1','--seed-port','8444','--mods','fake:md5,split'])
                v6=subprocess.run(['curl','--noproxy','*','--resolve','dpi.test:8444:[::1]',
                                   '--cacert',str(cert),'--max-time','3','-sS','https://dpi.test:8444/'],capture_output=True)
                if v6.returncode or v6.stdout!=b'x'*65536:raise RuntimeError('IPv6 modification failed: '+v6.stderr.decode())
                stop_daemon()
                if 'modified=0 ' in logs[-1]:raise RuntimeError('IPv6 bypassed modifier')
                # Certificate identity mismatch stops the control stage; no candidate may win.
                start(['--learn','--seed-host','other.test','--seed-ip','127.0.0.1','--seed-port','8443'])
                wait('event=control-incompatible ',3)
                stop_daemon()
                text=logs[-1]
                assert any(row['recipe']=='0' and row['reason']=='6' for row in events(text, 'probe-evidence')),text
                assert not any(events(text, event) for event in ('probe-start', 'confirmed', 'switch-provisional')),text
                # A complete small reply confirms reachability after a silent direct control.
                subprocess.run(['nft','add','rule','inet','dpi_test','emulate_dpi','ip','daddr','127.0.0.1','tcp','dport','8443','ip','length','>','300','@th,256,8','0x16','drop'],check=True,capture_output=True)
                mode.update(bytes=4,advertised=4,stall=0)
                seed=['--learn','--seed-host','dpi.test','--seed-ip','127.0.0.1','--seed-port','8443']
                start(seed);picked(wait('event=confirmed ',6),body_bytes=4)
                stop_daemon()
                # A partial large body must not win and cancel another candidate.
                mode.update(bytes=20000,advertised=65536,stall=6)
                start(seed);text=wait('event=learning-exhausted ',9)
                assert any((row['reason'],row['status'],row['bytes'])==('7','200','20000')
                           for row in events(text, 'probe-evidence')),text
                assert not any(events(text, event) for event in ('confirmed', 'switch-provisional')),text
                stop_daemon()
                mode.update(bytes=65536,advertised=65536,stall=0,chunked=True,padding=2300)
                start(seed);picked(wait('event=confirmed ',6));stop_daemon()
                mode['chunked']=False
                mode['padding']=0
                # Complete HTTP errors confirm reachability, not TLS-only evidence.
                for status in (403,404):
                    mode.update(bytes=4,advertised=4,status=status)
                    start(seed);picked(wait('event=confirmed ',6),status=status,body_bytes=4)
                    stop_daemon()
                mode.update(bytes=65536,advertised=65536,stall=0,status=200)
                # For *.googlevideo.com without --probe-resource the engine
                # verifies TLS without sending GET. Four TLS-only names build
                # a weak family prior; real clients to new names can GET /media.
                # Make split deterministically faster than disorder: the peer
                # loses out-of-order tails until the first TLS byte arrives.
                # DROP is remote (INPUT), so generated batches still count as
                # applied. Disorder then needs a retransmission; split does not.
                tls_rules="""add chain inet dpi_test tls_family_dpi { type filter hook input priority 0; policy accept; }
add set inet dpi_test tls_started { type inet_service; flags dynamic,timeout; timeout 30s; }
add rule inet dpi_test tls_family_dpi ip daddr 127.0.0.1 tcp dport 8443 meta mark & 0x40000000 != 0 ip length 53 @th,256,8 0x16 update @tls_started { tcp sport } accept
add rule inet dpi_test tls_family_dpi ip daddr 127.0.0.1 tcp dport 8443 tcp sport @tls_started accept
add rule inet dpi_test tls_family_dpi ip daddr 127.0.0.1 tcp dport 8443 tcp flags & syn == 0 ip length > 60 drop
"""
                subprocess.run(['nft','-f','-'],input=tls_rules,text=True,check=True,capture_output=True)
                tls_state=tmp/'tls-family-cache'
                for i in range(4):
                    start(['--learn','--state',str(tls_state),'--seed-host',f'r{i}.googlevideo.com','--seed-ip','127.0.0.1','--seed-port','8443'])
                    text=wait('event=provisional-only ',6)
                    picked(text, 'tls-family-evidence', reason=1, status=0, body_bytes=0)
                    assert not events(text, 'confirmed'),text
                    stop_daemon()
                for i in (4,5):
                    start(['--learn','--state',str(tls_state)])
                    before=time.monotonic();response=curl(host=f'r{i}.googlevideo.com',path='/media')
                    measurements[f'tls_family_first_flow_{i}_ms']=round((time.monotonic()-before)*1000,2)
                    assert response.returncode==0 and response.stdout==b'x'*65536,response.stderr.decode()+log.read_text()
                    text=wait('event=provisional-only ',6)
                    picked(text, 'tls-family-evidence', reason=1, status=0, body_bytes=0)
                    # Обход выдан без контрольной пробы и RST; проверка идёт потом, фоном.
                    assert 'event=tcp-retained-prior-progress ' in text,text
                    before_progress,after_progress=text.split('event=tcp-retained-prior-progress ',1)
                    assert events(before_progress,'tcp-family-first-trial'),text
                    assert not events(before_progress,'probe-start') and 'event=family-background-verify ' in after_progress,text
                    assert not events(text,'client-reset') and not events(text,'confirmed'),text
                    stop_daemon()
                    entries=[line.split() for line in tls_state.read_text().splitlines() if line.startswith('E ')]
                    assert entries and all(row[2]=='0' for row in entries),entries
                    assert any(row[9]==f'r{i}.googlevideo.com' and row[10]!='0' for row in entries),entries
                subprocess.run(['nft','flush','chain','inet','dpi_test','tls_family_dpi'],check=True,capture_output=True)
                subprocess.run(['nft','flush','chain','inet','dpi_test','emulate_dpi'],check=True,capture_output=True)
                # A different DPI model ignores MD5/segmentation and opens a
                # tuple only after a fake without MD5. Generated fakes are
                # dropped by the fixture, never delivered to the TLS peer.
                # This is a controlled rejection-axis hypothesis, not proof
                # that an ISP uses this classifier.
                adaptive_rules="""add chain inet dpi_test adaptive_dpi { type filter hook input priority 0; policy accept; }
add set inet dpi_test opened { type inet_service; flags dynamic,timeout; timeout 10s; }
add rule inet dpi_test adaptive_dpi ip daddr 127.0.0.1 tcp dport 8443 meta mark & 0x40000000 != 0 tcp doff 8 ip length > 300 @th,256,8 0x16 update @opened { tcp sport } drop
add rule inet dpi_test adaptive_dpi ip daddr 127.0.0.1 tcp dport 8443 tcp sport @opened accept
add rule inet dpi_test adaptive_dpi ip daddr 127.0.0.1 tcp dport 8443 tcp flags & syn == 0 ip length > 60 drop
"""
                subprocess.run(['nft','-f','-'],input=adaptive_rules,text=True,check=True,capture_output=True)
                adaptive_state=tmp/'adaptive-cache'
                before=time.monotonic();start(seed+['--state',str(adaptive_state)])
                text=wait('event=confirmed ',12)
                measurements['adaptive_rejection_axis_cold_ms']=round((time.monotonic()-before)*1000,2)
                assert 'event=interaction-candidate-added ' in text,text
                assert picked(text)['recipe'] in ('13','14'),text
                cached=curl();assert cached.returncode==0 and cached.stdout==b'x'*65536,cached.stderr
                stop_daemon()
                # Learned parameters, rather than the generator's pool ID,
                # must remain applicable after a restart.
                start(['--learn','--state',str(adaptive_state)])
                before=time.monotonic();cached=curl()
                measurements['adaptive_rejection_axis_cached_ms']=round((time.monotonic()-before)*1000,2)
                assert cached.returncode==0 and cached.stdout==b'x'*65536,cached.stderr
                stop_daemon()
                assert 'probe-start' not in logs[-1],logs[-1]
                # Предсказание рабочего: те же правила, четыре имени разных доменов одной
                # подсети. Без предсказания каждое имя ищется с нуля; с ним четвёртое
                # начинает с рецепта, который работал на трёх предыдущих.
                for predict in (False,True):
                    pred_state=tmp/('predict-'+('on' if predict else 'off'));times=[];probe_counts=[];winners=[]
                    for name in ('www.pa.test','www.pb.test','www.pc.test','www.pd.test'):
                        before=time.monotonic()
                        start(['--learn','--seed-host',name,'--seed-ip','127.0.0.1','--seed-port','8443','--state',str(pred_state)],None if predict else {'STEER_DPI_NO_PREDICT':'1'})
                        text=wait('event=confirmed ',16)
                        times.append(round((time.monotonic()-before)*1000));probe_counts.append(text.count('event=probe-start '))
                        winners.append(int(picked(text)['recipe']));stop_daemon()
                    tag='prediction_on' if predict else 'prediction_off'
                    measurements[tag+'_cold_ms']=times;measurements[tag+'_probes']=probe_counts
                    measurements[tag+'_winners']=winners
                    if predict:
                        stats=[line for line in logs[-1].splitlines() if line.startswith('event=learning-stats')]
                        assert stats and 'prediction_abstained=' in stats[0],logs[-1]
                        measurements['prediction_stats']=stats[0]
                subprocess.run(['nft','flush','chain','inet','dpi_test','adaptive_dpi'],check=True,capture_output=True)
                # Queue bypass after consumer shutdown in this namespace.
                bypass=curl()
                if bypass.returncode or bypass.stdout!=b'x'*65536:raise RuntimeError('queue bypass failed')
                # Очередь по умолчанию fail-open; --strict оставляет потерю при переполнении.
                assert all('mode=fail-open' in text for text in logs),logs[0]
                start(['--strict']);assert 'mode=strict' in wait('event=queue-mode',2);stop_daemon()
                assert 'mode=strict' in logs[-1] and 'mode=fail-open' not in logs[-1]
                start(['--cache-limit','64','--family-limit','32','--predict-limit','128'])
                assert 'cache_limit=64 family_limit=32 predict_limit=128' in wait('event=queue-mode',2);stop_daemon()
                print(json.dumps({'namespace_test':'passed','automatic_detection':True,'original_flow_recovered':True,
                                  'cached_body_bytes':len(cached.stdout),'bypass_body_bytes':len(bypass.stdout),
                                  'state_restored':True,'exact_host_scope':True,'path_epoch_invalidated':True,'live_path_reload_invalidates_cache':True,
                                  'certificate_failure_rejected':True,'ipv6_native':True,'complete_short_body_confirmed':True,
                                  'partial_body_rejected':True,'chunked_body_confirmed':True,'client_reset_on_winner':True,
                                  'fragmented_retained_prefix':True,'fragmented_hello_deferred':bool(fragmented_held_cases),
                                  'fragmented_hello_held_cases':fragmented_held_cases,'fragmented_hello_safe_fallback':True,
                                  'cached_explicit_recipe_retested':True,'corrupt_checkpoint_relearns':True,'real_client_timestamp_capability_filtered':True,'adaptive_rejection_axis':True,'tls_family_first_flow_after_restart':True,'tls_only_not_body_proof':True,'native_modifications':mods,
                                  'tcp_1620':volume_result,'measurements':measurements,'logs':logs},indent=2))
            finally:
                stop_daemon();server.shutdown();server6.shutdown()



if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--inside',action='store_true');parser.add_argument('--binary',type=Path,default=ROOT/'build/steer-dpi-live');a=parser.parse_args()
    if a.inside:inside(a.binary.resolve())
    else:
        command=['sudo','-n','unshare','--net',sys.executable,str(Path(__file__).resolve()),'--inside','--binary',str(a.binary.resolve())]
        result=subprocess.run(command,capture_output=True,text=True)
        if result.returncode:
            sys.stderr.write(result.stdout+result.stderr);sys.exit(result.returncode)
        sys.stdout.write(result.stdout)
