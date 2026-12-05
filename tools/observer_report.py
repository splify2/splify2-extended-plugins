#!/usr/bin/env python3
"""Summarize observer events and paired probes without treating silence as DPI proof."""
import argparse
import collections
import hashlib
import json
from pathlib import Path


def describe(path):
    return {'path': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}


def report(events, probes):
    rows = [json.loads(line) for line in events.read_text().splitlines() if line.strip()]
    groups = collections.defaultdict(list)
    for r in rows:
        groups[r['v']].append(r)
    counts = {}
    for verdict, rs in sorted(groups.items()):
        times = sorted(r['ms'] for r in rs if r.get('ms') is not None)
        # A strict subset: no idle field is unknown, not a fabricated zero.
        artifact = sum(r.get('d', {}).get('idle') is not None and r['d']['idle'] <= 0
                       and r['d'].get('by') != 'client-gave-up' for r in rs)
        counts[verdict] = {'n': len(rs), 'nonpositive_idle': artifact,
                           'p50_ms': times[len(times)//2] if times else None,
                           'p90_ms': times[min(len(times)-1, int(len(times)*.9))] if times else None}
    paired = []
    for path in probes:
        by = collections.defaultdict(list)
        for row in json.loads(path.read_text()):
            by[row['v']].append(row)
        summaries = {}
        for verdict, rs in sorted(by.items()):
            direct = collections.Counter((r.get('direct') or {}).get('res', 'unknown') for r in rs)
            alternate = collections.Counter((r.get('warp') or {}).get('res', 'unknown') for r in rs)
            paired_ok = sum((r.get('direct') or {}).get('res') != 'ok'
                            and (r.get('direct') or {}).get('res') is not None
                            and (r.get('warp') or {}).get('res') == 'ok' for r in rs)
            summaries[verdict] = {'n': len(rs), 'direct': dict(direct), 'alternate': dict(alternate),
                                   'direct_failure_alternate_ok': paired_ok}
        paired.append({'source': describe(path), 'summary': summaries})
    return {'schema': 1, 'source': describe(events), 'rows': len(rows),
            'meaning': 'descriptive counts, paired route evidence; not measured precision or recall',
            'detectors': counts, 'paired_probes': paired}


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('events', type=Path)
    p.add_argument('--probe', type=Path, action='append', default=[])
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    a.output.write_text(json.dumps(report(a.events, a.probe), ensure_ascii=False, indent=2)+'\n')
