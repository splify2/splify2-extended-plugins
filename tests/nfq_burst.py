#!/usr/bin/env python3
"""Всплеск пакетов через NFQUEUE в отдельном сетевом пространстве имён.
Показывает, что при всплеске пакеты не уходят мимо потребителя (мимо DPI), и
считает цену обработки: процессорное время и системные вызовы на пакет.
Хост не меняется: sudo нужен только для unshare --net."""
import argparse, json, os, subprocess, sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]

def inside(binary, burst, args):
    subprocess.run(['ip','link','set','lo','up'],check=True)
    rules = """add table inet bench
add chain inet bench input { type filter hook input priority 0; policy accept; }
add rule inet bench input ip daddr 127.0.0.1 udp dport 9000 queue num 77 bypass
"""
    subprocess.run(['nft','-f','-'],input=rules,text=True,check=True,capture_output=True)
    queue_args = ['queue','77'] + args
    q = subprocess.Popen([str(binary)] + queue_args, stdout=subprocess.PIPE, text=True)
    s = subprocess.Popen([str(binary),'sink','9000'], stdout=subprocess.PIPE, text=True)
    assert q.stdout.readline().strip() == 'ready' and s.stdout.readline().strip() == 'ready'
    sent = json.loads(subprocess.run([str(binary),'send','9000',str(burst)],capture_output=True,text=True,check=True).stdout)['sent']
    qr = json.loads(q.communicate(timeout=30)[0].strip().splitlines()[-1])
    sr = json.loads(s.communicate(timeout=30)[0].strip().splitlines()[-1])
    seen, delivered = qr['queue_seen'], sr['sink_delivered']
    result = {'sent': sent, 'queue_seen': seen, 'delivered': delivered,
              'bypassed_past_queue': max(0, delivered - seen), 'lost': max(0, sent - delivered),
              'cpu_us_per_packet': round((qr['user_ms'] + qr['sys_ms']) * 1000 / max(seen, 1), 2),
              'busy_ms': qr['busy_ms']}
    if 'flushes' in qr:
        result['verdicts_per_sendto'] = round(qr['verdicts'] / max(qr['flushes'], 1), 2)
    print(json.dumps(result))

if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--inside', action='store_true'); p.add_argument('--binary', type=Path, default=ROOT/'build/nfq-bench')
    p.add_argument('--burst', type=int, default=3000)
    p.add_argument('queue_args', nargs='*')
    a = p.parse_args()
    if a.inside: inside(a.binary.resolve(), a.burst, a.queue_args)
    else:
        r = subprocess.run(['sudo','-n','unshare','--net',sys.executable,str(Path(__file__).resolve()),'--inside','--binary',str(a.binary.resolve()),'--burst',str(a.burst)] + a.queue_args, capture_output=True, text=True)
        sys.stdout.write(r.stdout); sys.stderr.write(r.stderr); sys.exit(r.returncode)
