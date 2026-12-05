#!/usr/bin/env python3
"""Independent HTTP/3 server and typed UDP tests in an empty network namespace.
Test dependency only: aioquic (pylsqpack included). Runtime uses neither Python
nor aioquic. Invoke --python-path for a temporary pip --target installation.
"""
import argparse
import asyncio
import json
import logging
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
ROOT = Path(__file__).resolve().parents[1]


def inside(dependencies,binary):
    if dependencies:
        sys.path.insert(0, dependencies)
    from aioquic.asyncio import serve, connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.buffer import Buffer
    from aioquic.h3.connection import H3Connection, H3_ALPN
    from aioquic.h3.events import HeadersReceived, DataReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.crypto import CryptoPair
    from aioquic.quic.packet import pull_quic_header, QuicPacketType, QuicProtocolVersion
    logging.getLogger('quic').setLevel(logging.CRITICAL)
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    Path('/proc/sys/net/netfilter/nf_conntrack_acct').write_text('1\n')
    with tempfile.TemporaryDirectory(prefix='recheck-udp-') as directory:
        tmp = Path(directory)
        cert, key = tmp/'cert.pem', tmp/'key.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-days', '1', '-subj', '/CN=dpi.test', '-addext',
                        'subjectAltName=DNS:dpi.test', '-keyout', str(key), '-out', str(cert)],
                       check=True, capture_output=True)
        mode = {'dpi': False, 'disorder': False, 'udp_fakes': 1, 'quic_dropped': 0}
        allowed = set()
        poisoned = set()
        class HTTP(QuicConnectionProtocol):
            def __init__(self, *a, **kw):
                super().__init__(*a, **kw)
                self.http = H3Connection(self._quic)
            def quic_event_received(self, event):
                for e in self.http.handle_event(event):
                    if isinstance(e, HeadersReceived):
                        self.http.send_headers(e.stream_id, [(b':status', b'200'),
                                               (b'content-length', b'65536')])
                        self.http.send_data(e.stream_id, b'x'*65536, end_stream=True)
                        self.transmit()
        def accepts(data, addr):
            if not mode['dpi']:
                return True
            try:
                buf = Buffer(data=data)
                h = pull_quic_header(buf, host_cid_length=8)
                if h.packet_type != QuicPacketType.INITIAL:
                    return True
                identity = (addr, h.destination_cid)
                if addr in poisoned:
                    mode['quic_dropped']+=1
                    return False
                if identity in allowed:
                    return True
                crypt = CryptoPair()
                crypt.setup_initial(h.destination_cid, False, h.version)
                _, plain, _ = crypt.decrypt_packet(data[:h.packet_length], buf.tell(), 0)
                frames = Buffer(data=plain)
                offsets = []
                while not frames.eof():
                    kind = frames.pull_uint_var()
                    if kind in (0, 1):
                        continue
                    if kind == 6:
                        offsets.append(frames.pull_uint_var())
                        frames.pull_bytes(frames.pull_uint_var())
                    elif kind in (2, 3):
                        frames.pull_uint_var(); frames.pull_uint_var()
                        ranges = frames.pull_uint_var(); frames.pull_uint_var()
                        for _ in range(ranges):
                            frames.pull_uint_var(); frames.pull_uint_var()
                        if kind == 3:
                            for _ in range(3): frames.pull_uint_var()
                    else:
                        break
                ok = len(offsets) >= 2 and (not mode['disorder'] or offsets[0] > offsets[1])
                if ok:
                    allowed.add(identity)
                    return True
                mode['quic_dropped'] += 1
                # Native v1 clients have zero SCID; foreign seed fakes must
                # not poison the real flow. The tuple stays blocked forever.
                if not h.source_cid: poisoned.add(addr)
                return False
            except Exception:
                return True  # emulator is deliberately limited to Initial
        loop = asyncio.new_event_loop()
        ready = threading.Event()
        servers = []
        async def start_servers():
            config = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
            config.load_cert_chain(cert, key)
            for host,port,retry in [('127.0.0.1',8443,False),('127.0.0.2',8443,False),('127.0.0.3',8443,False),('127.0.0.1',8445,True)]:
                server = await serve(host, port, configuration=config, create_protocol=HTTP, retry=retry)
                original = server.datagram_received
                def receive(data, addr, original=original):
                    if accepts(data, addr): original(data, addr)
                server.datagram_received = receive
                servers.append(server)
            ready.set()
        def run_server():
            asyncio.set_event_loop(loop)
            loop.run_until_complete(start_servers())
            loop.run_forever()
        thread = threading.Thread(target=run_server, daemon=True)
        thread.start()
        assert ready.wait(5)
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(('127.0.0.1', 3478)); udp.settimeout(.1)
        udp_done = threading.Event()
        fake_counts = {}
        sticky_udp = {'enabled': False, 'blocked': set()}
        def udp_server(udp):
            while not udp_done.is_set():
                try: data, addr = udp.recvfrom(4096)
                except socket.timeout: continue
                except OSError: break
                if len(data)==1200 and data[0]&0x80:
                    if sticky_udp['enabled']:fake_counts[addr]=fake_counts.get(addr,0)+1
                    continue
                if len(data) == 100 and data[4:8] == bytes.fromhex('2112a442'):
                    fake_counts[addr] = fake_counts.get(addr, 0)+1
                    # Deliberately send a valid reply for the FAKE transaction.
                    # It must never train a winner or unblock the real request.
                    reply = b'\x01\x01\x00\x0c'+data[4:20]+b'\x00\x20\x00\x08\x00\x01\x11\x22\x33\x44\x55\x66'
                    udp.sendto(reply, addr)
                    continue
                if sticky_udp['enabled']:
                    if not fake_counts.get(addr,0):sticky_udp['blocked'].add(addr)
                    if addr in sticky_udp['blocked']:continue
                if fake_counts.get(addr, 0) < mode['udp_fakes']: continue
                if len(data) == 20 and data[:2] == b'\0\1':
                    reply = b'\x01\x01\x00\x0c'+data[4:20]+b'\x00\x20\x00\x08\x00\x01\x11\x22\x33\x44\x55\x66'
                    udp.sendto(reply, addr)
                elif len(data) == 74 and data[:4] == b'\0\1\0F':
                    if data[4:8]==b'\xff'*4:continue # Silent speculative companion socket.
                    reply = b'\0\2\0F'+data[4:8]+b'127.0.0.1\0'.ljust(64,b'\0')+b'\xc3\x50'
                    udp.sendto(reply, addr)
        extra_udp=[]
        for port in [3479,3480,3481,3482]:
            sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);sock.bind(('127.0.0.1',port));sock.settimeout(.1);extra_udp.append(sock)
        for sock in [udp]+extra_udp:threading.Thread(target=udp_server,args=(sock,),daemon=True).start()
        nft = '''table inet recheck_test {
 chain pre_nat { type nat hook prerouting priority -100; policy accept; }
 chain local_nat { type nat hook output priority -100; policy accept; }
 chain post_nat { type nat hook postrouting priority 100; policy accept;
  ip saddr 127.0.0.1 udp dport { 8443,8445,3478,3479,3480,3481,3482 } snat to 127.0.0.4
 }
 chain generated { type filter hook output priority -403; policy accept;
  meta mark & 0x40000000 != 0 notrack
 }
 chain out { type filter hook postrouting priority 104; policy accept;
  meta mark & 0x40000000 != 0 return
  ip daddr 127.0.0.0/8 udp dport { 8443,8445,3478,3479,3480,3481,3482 } ct original packets <= 12 queue flags bypass to 342
  ip saddr 127.0.0.0/8 udp sport { 8443,8445,3478,3479,3480,3481,3482 } ct reply packets <= 8 queue flags bypass to 342
 }
}'''
        subprocess.run(['nft','-f','-'], input=nft, text=True, check=True)
        proc = output = None
        log = tmp/'live.log'
        logs = []
        results = {}
        base = [str(binary), '--queue', '342', '--skip-mark',
                '0x40000000', '--probe-mark', '0x1000', '--interface', 'lo', '--ca', str(cert)]
        def stop_daemon():
            nonlocal proc, output
            if proc and proc.poll() is None:
                proc.send_signal(signal.SIGTERM); proc.wait(timeout=3)
            if output: output.close()
            if proc and proc.returncode: raise RuntimeError(log.read_text())
            if log.exists(): logs.append(log.read_text())
            proc = output = None
        def start(extra):
            nonlocal proc, output
            output = log.open('w')
            proc = subprocess.Popen(base+extra, stdout=output, stderr=subprocess.STDOUT,
                                    env={**os.environ, 'STEER_DPI_TRACE':'64',
                                         'RECHECK_EXPERIMENTAL_QUIC_MIGRATION':'1'})
            end = time.monotonic()+3
            while 'event=ready' not in log.read_text():
                if proc.poll() is not None or time.monotonic()>end: raise RuntimeError(log.read_text())
                time.sleep(.01)
        def quic(host='dpi.test', address='127.0.0.1', port=8443):
            p = subprocess.run([str(ROOT/'build/recheck-quic-probe'),host,address,str(port),
                                'lo','0',str(cert)],capture_output=True,text=True,timeout=6)
            records = [json.loads(line) for line in p.stdout.splitlines() if line.startswith('{')]
            return p, records
        def handshake(discovery=False,port=3478):
            client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            client.settimeout(2)
            transaction = os.urandom(4 if discovery else 12)
            request = b'\0\1\0F'+transaction+bytes(64)+b'\x2d\x31' if discovery else b'\0\1\0\0'+bytes.fromhex('2112a442')+transaction
            started = time.monotonic(); client.sendto(request,('127.0.0.1',port))
            try:
                # Fake transaction replies may reach the endpoint but must not
                # satisfy its real request or teach the detector.
                while True:
                    reply = client.recv(4096)
                    tid = reply[4:8] if discovery else reply[8:20]
                    if tid == transaction: break
                return round((time.monotonic()-started)*1000)
            finally: client.close()
        try:
            for modification in ['quic-fake','quic-split','quic-disorder','quic-fake,quic-disorder']:
                start(['--seed-host','dpi.test','--seed-ip','127.0.0.1','--seed-port','8443',
                       '--transport','quic1','--mods',modification])
                p, records = quic()
                assert p.returncode == 0 and records[-1]['body_bytes'] == 65536, (p.stdout,log.read_text())
                assert 'action=modify' in log.read_text()
                results[modification] = records[-1]['elapsed_ms']
                stop_daemon()
            start(['--seed-host','dpi.test','--seed-ip','127.0.0.1','--seed-port','8445',
                   '--transport','quic1','--mods','quic-disorder'])
            p, records = quic(port=8445)
            assert p.returncode == 0 and records[-1]['body_bytes']==65536, (p.stdout,log.read_text())
            results['integrity_checked_retry_ms']=records[-1]['elapsed_ms']
            stop_daemon()
            class Client(QuicConnectionProtocol):
                def __init__(self,*a,**kw):
                    super().__init__(*a,**kw);self.http=H3Connection(self._quic);self.body=bytearray();self.done=asyncio.get_running_loop().create_future()
                def quic_event_received(self,event):
                    for e in self.http.handle_event(event):
                        if isinstance(e,DataReceived):
                            self.body.extend(e.data)
                            if e.stream_ended and not self.done.done():self.done.set_result(bytes(self.body))
                def request(self):
                    stream=self._quic.get_next_available_stream_id()
                    self.http.send_headers(stream,[(b':method',b'GET'),(b':scheme',b'https'),(b':authority',b'dpi.test'),(b':path',b'/')],end_stream=True);self.transmit()
            async def quic2():
                config=QuicConfiguration(is_client=True,alpn_protocols=H3_ALPN,server_name='dpi.test',cafile=str(cert),supported_versions=[QuicProtocolVersion.VERSION_2])
                async with connect('127.0.0.1',8443,configuration=config,create_protocol=Client) as client:
                    client.request();return await asyncio.wait_for(client.done,4)
            start(['--seed-host','dpi.test','--seed-ip','127.0.0.1','--seed-port','8443',
                   '--transport','quic2','--mods','quic-fake,quic-disorder'])
            begun=time.monotonic();body=asyncio.run(quic2());assert len(body)==65536
            assert 'action=modify' in log.read_text();results['independent_v2_ms']=round((time.monotonic()-begun)*1000)
            stop_daemon()
            start(['--learn'])
            p, records = quic('wrong.test')
            assert p.returncode != 0 and not records[-1]['certificate_ok']
            stop_daemon()
            mode['dpi'] = True
            start(['--learn'])
            p, records = quic()
            assert p.returncode == 0 and records[-1]['body_bytes'] == 65536, (p.stdout, log.read_text())
            assert 'event=quic-port-migrated' in log.read_text(), log.read_text()
            results['cold_original_connection_ms'] = records[-1]['elapsed_ms']
            p, records = quic(address='127.0.0.2')
            assert p.returncode == 0, (p.stdout, log.read_text())
            results['warm_new_ip_ms'] = records[-1]['elapsed_ms']
            assert results['warm_new_ip_ms'] < 700
            mode['disorder'] = True
            p, records = quic(address='127.0.0.3')
            assert p.returncode == 0, (p.stdout, log.read_text())
            results['stale_prior_new_ip_ms'] = records[-1]['elapsed_ms']
            assert results['stale_prior_new_ip_ms'] < 700
            # New CID, same target, formerly working split must be invalidated.
            p, records = quic(address='127.0.0.2')
            assert p.returncode == 0, (p.stdout, log.read_text())
            results['warm_regression_ms'] = records[-1]['elapsed_ms']
            assert results['warm_regression_ms'] < 700
            stop_daemon()
            mode['dpi'] = False
            start(['--learn', '--state', str(tmp/'state')])
            results['stun_first_ms'] = handshake()
            assert results['stun_first_ms'] < 700
            results['stun_cached_ms'] = handshake()
            assert results['stun_cached_ms'] < 100
            mode['udp_fakes'] = 2
            results['stun_regression_ms'] = handshake()
            assert results['stun_regression_ms'] < 700
            results['discord_discovery_ms'] = handshake(True)
            assert results['discord_discovery_ms'] < 700
            companion=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
            try:
                companion.sendto(b'\0\1\0F'+b'\xff'*4+bytes(64)+b'\x2d\x31',('127.0.0.1',3478))
                results['discovery_parallel_healthy_ms']=handshake(True)
                time.sleep(.8)
                results['discovery_after_silent_companion_ms']=handshake(True)
                assert results['discovery_after_silent_companion_ms']<100
            finally:companion.close()
            results['discovery_training_second_endpoint_ms']=handshake(True,3479)
            results['discovery_training_third_endpoint_ms']=handshake(True,3480)
            sticky_udp['enabled']=True
            results['discovery_class_new_endpoint_ms']=handshake(True,3481)
            assert results['discovery_class_new_endpoint_ms']<100
            assert 'event=udp-discovery-class-trial' in log.read_text(),log.read_text()
            assert 'event=udp-correlated-progress' in log.read_text()
            stop_daemon()
            assert (tmp/'state').read_text().startswith('DPI8 ')
            # Expire only the saved leases. Retained exact UDP experience
            # must be tried before the first original, then re-correlated.
            state_lines=(tmp/'state').read_text().splitlines()
            state_lines=[line if line.startswith(('DPI','F ')) else ' '.join(['E','0']+line.split(' ')[2:]) for line in state_lines]
            (tmp/'state').write_text('\n'.join(state_lines)+'\n')
            sticky_udp['enabled']=True
            start(['--learn','--state',str(tmp/'state')])
            results['discovery_retained_prior_restart_ms']=handshake(True)
            assert results['discovery_retained_prior_restart_ms']<100
            assert 'event=udp-retained-prior-trial' in log.read_text(),log.read_text()
            assert 'event=udp-correlated-progress' in log.read_text()
            results['discovery_class_new_endpoint_after_restart_ms']=handshake(True,3482)
            assert results['discovery_class_new_endpoint_after_restart_ms']<100
            assert 'event=udp-discovery-class-trial' in log.read_text(),log.read_text()
            stop_daemon()
            # An old tuple stays poisoned even after later fakes. A new tuple
            # must get its trial fakes before the first original request.
            sticky_udp['enabled']=True
            start(['--learn'])
            try:
                handshake(True)
                raise AssertionError('poisoned original tuple unexpectedly recovered')
            except socket.timeout:pass
            assert 'event=udp-learning-exhausted' in log.read_text(),log.read_text()
            results['discovery_first_packet_trial_ms']=handshake(True)
            assert results['discovery_first_packet_trial_ms']<100
            assert 'event=udp-first-packet-trial' in log.read_text()
            assert 'event=udp-correlated-progress' in log.read_text()
            stop_daemon()
            # NFQUEUE absence is fail-open. Public real network untouched.
            p, records = quic()
            assert p.returncode == 0
            results['bypass_ms'] = records[-1]['elapsed_ms']
            print(json.dumps({'tests':'HTTP/3 and UDP namespace', 'results':results,
                              'emulated_dpi_drops':mode['quic_dropped'], 'source_nat':True, 'sticky_tuple_block':True, 'logs':logs}, indent=2))
        finally:
            stop_daemon(); udp_done.set()
            loop.call_soon_threadsafe(loop.stop); thread.join(timeout=2)
            for server in servers: server.close()
            udp.close()
            for sock in extra_udp:sock.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--inside',action='store_true')
    parser.add_argument('--python-path')
    parser.add_argument('--binary',type=Path,default=ROOT/'build/steer-dpi-live')
    args = parser.parse_args()
    if args.inside:
        inside(args.python_path,args.binary.resolve())
    else:
        command = ['sudo','-n','unshare','--net',sys.executable,str(Path(__file__).resolve()),'--inside','--binary',str(args.binary.resolve())]
        if args.python_path: command += ['--python-path',str(Path(args.python_path).resolve())]
        p = subprocess.run(command,capture_output=True,text=True)
        sys.stdout.write(p.stdout); sys.stderr.write(p.stderr); sys.exit(p.returncode)
