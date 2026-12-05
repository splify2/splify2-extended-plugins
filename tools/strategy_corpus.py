#!/usr/bin/env python3
"""Inventory pinned local checkouts, never execute upstream scripts.
Counts describe recipe prevalence, not measured bypass success.
"""
import argparse, collections, hashlib, json, re, subprocess
from pathlib import Path

SOURCES = {
    'IndeecFOX/zapret4rocket': ['config.default'],
    'Flowseal/zapret-discord-youtube': ['general*.bat'],
    'StressOzz/Zapret-Manager': ['Strategies.md', 'Strategies_For_Youtube.md'],
}
OPTION = re.compile(r'--([a-zA-Z0-9-]+)(?:=("[^"\n]*"|[^\s]+))?')

def inventory(root):
    sources, profiles = [], []
    for repo, globs in SOURCES.items():
        checkout = root / repo.replace('/', '--')
        sha = subprocess.check_output(['git', '-C', str(checkout), 'rev-parse', 'HEAD'], text=True).strip()
        files = sorted({p for glob in globs for p in checkout.glob(glob)})
        sources.append({'repository': repo, 'commit': sha, 'files': [str(p.relative_to(checkout)) for p in files]})
        for path in files:
            data = path.read_text(errors='replace')
            if path.suffix == '.md':
                chunks = re.findall(r'```[^\n]*\n(.*?)```', data, re.S)
            else:
                # Only active option lines. No shell evaluation, expansion or BAT execution.
                data = '\n'.join(line for line in data.splitlines() if line.strip().startswith('--'))
                chunks = re.split(r'--new(?:\s|$)', data)
            for ordinal, chunk in enumerate(chunks, 1):
                opts = collections.defaultdict(list)
                for key, value in OPTION.findall(chunk):
                    opts[key].append(value.strip('"').rstrip('^'))
                if not opts.get('dpi-desync'):
                    continue
                # Scalar mode is last-wins, repeated fake blobs stay ordered.
                features = {k: v for k, v in opts.items() if k.startswith(('dpi-desync', 'dup', 'ip-id'))}
                signature = hashlib.sha256(json.dumps(features, sort_keys=True).encode()).hexdigest()[:16]
                profiles.append({'repository': repo, 'commit': sha, 'file': str(path.relative_to(checkout)),
                                 'profile': ordinal, 'protocol': 'tcp' if 'filter-tcp' in opts else 'udp' if 'filter-udp' in opts else 'unknown',
                                 'modes': opts['dpi-desync'][-1].split(','), 'features': dict(features),
                                 'signature': signature, 'duplicate_scalar_mode': len(opts['dpi-desync']) > 1})
    by_source = {}
    for source in sources:
        repo = source['repository']
        rows = [r for r in profiles if r['repository'] == repo]
        unique = {r['signature']: r for r in rows}.values()
        by_source[repo] = {'profiles': len(rows), 'unique_recipes': len({r['signature'] for r in rows}),
                           'modes_raw': dict(collections.Counter(m for r in rows for m in set(r['modes']))),
                           'modes_unique': dict(collections.Counter(m for r in unique for m in set(r['modes']))),
                           'protocols': dict(collections.Counter(r['protocol'] for r in rows))}
    return {'schema': 1, 'meaning': 'recipe prevalence only; success rates unavailable',
            'sources': sources, 'summary': by_source, 'profiles': profiles}

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('checkout_root', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.write_text(json.dumps(inventory(args.checkout_root), ensure_ascii=False, indent=2) + '\n')
