#!/usr/bin/env python3
"""Summarize recommendation mentions; zero is a configured default, not direct."""
import argparse
import collections
import hashlib
import json
import re
from pathlib import Path


def report(recommendations, config):
    text = recommendations.read_text()
    rows, invalid = [], 0
    for line in text.splitlines():
        parts = line.split('|')
        groups = {}
        for field in parts[1:]:
            match = re.fullmatch(r'(UDP|TCP|GV|RKN):\s*(\d+(?:\s*,\s*\d+)*)', field.strip())
            if match:
                groups[match[1]] = list(dict.fromkeys(int(n) for n in match[2].split(',')))
        if not groups:
            invalid += 1
            continue
        rows.append({'label': parts[0].strip(), 'groups': groups})
    unique = {json.dumps(row, sort_keys=True): row for row in rows}.values()
    summary = {}
    for group in ('UDP','TCP','GV','RKN'):
        selected = [r['groups'][group] for r in unique if group in r['groups']]
        mentions = collections.Counter(n for values in selected for n in values)
        first = collections.Counter(values[0] for values in selected if values)
        summary[group] = {'rows':len(selected), 'mentions': dict(mentions.most_common()),
                          'first_listed':dict(first.most_common())}
    mapping = {}
    for line in config.read_text().splitlines():
        if not line.strip().startswith('--') or '--dpi-desync=' not in line:
            continue
        modes = re.findall(r'--dpi-desync=([^\s]+)',line)[-1].split(',')
        for protocol, group, number in re.findall(r'/extra_strats/(TCP|UDP)/(YT|GV|RKN)/(\d+)\.txt',line):
            group = 'UDP' if protocol=='UDP' else 'TCP' if group=='YT' else group
            mapping.setdefault(group,{})[number] = {'modes':modes,
                'split':re.findall(r'--dpi-desync-split-pos=([^\s]+)',line),
                'fooling':re.findall(r'--dpi-desync-fooling=([^\s]+)',line)}
    return {'schema':1,'source_url':'https://github.com/IndeecFOX/zapret4rocket/blob/535c189b0da9265d941e73be9ac56783933703a5/recommendations.txt',
            'commit':'535c189b0da9265d941e73be9ac56783933703a5',
            'recommendations_sha256':hashlib.sha256(recommendations.read_bytes()).hexdigest(),
            'config_sha256':hashlib.sha256(config.read_bytes()).hexdigest(),
            'lines':len(text.splitlines()),'parsed':len(rows),'invalid':invalid,
            'unique_rows':len(unique),'missing_gv':sum('GV' not in r['groups'] for r in rows),
            'meaning':'mentions and list order, not measured success; 0 means configured default; no timestamps or trials',
            'groups':summary,'numbered_mechanisms':mapping}

if __name__ == '__main__':
    p=argparse.ArgumentParser();p.add_argument('recommendations',type=Path);p.add_argument('config',type=Path)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    a.output.write_text(json.dumps(report(a.recommendations,a.config),ensure_ascii=False,indent=2)+'\n')
