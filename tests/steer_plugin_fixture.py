"""Private test installation. Neither install a system plugin nor modify the controller directory."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


def isolated(args):
    p = subprocess.run(['unshare', '--net', 'true'], capture_output=True, text=True)
    if p.returncode:
        print('SKIP: ' + p.stderr.strip(), file=sys.stderr)
        sys.exit(77)
    subprocess.run(['unshare', '--net', sys.executable, *args], check=True)


def setup(directory, controller, binary, lan, wan):
    root = Path(os.environ.get('STEER_SRC', controller.parent.parent))
    plugin = directory / 'plugins' / 'recheck'
    shutil.copytree(root / 'plugins' / 'recheck', plugin)
    manifest = plugin / 'plugin.json'
    version = (Path(__file__).resolve().parents[1] / 'VERSION').read_text().strip()
    manifest.write_text(manifest.read_text().replace('@VERSION@', version))
    (plugin / 'bin').mkdir()
    subprocess.run(['go', 'build', '-o', plugin / 'bin' / 'adapter', root / 'tools/recheck-helper/main.go'],
                   check=True, env={**os.environ, 'CGO_ENABLED': '0'})
    shutil.copy2(binary, plugin / 'bin' / 'steer-dpi-live')
    etc = directory / 'plugins-etc'
    etc.mkdir(); (directory / 'state').mkdir()
    os.environ.update(STEER_PLUGINS_ROOT=str(plugin.parent), STEER_PLUGINS_ETC=str(etc),
                      STEER_SOCKET=str(directory/'ctl.sock'))
    spec = directory / 'spec.yaml'
    spec.write_text('version: 2\nlan: {devices: [' + lan + ']}\noutputs:\n  adaptive: ' +
                    json.dumps({'kind': 'recheck', 'interface': wan, 'ca': str(directory/'cert'), 'on_fail': 'direct'}) +
                    '\nrules: [{name: dpi, to: all, out: adaptive}]\n')
    rules = subprocess.check_output([controller, 'apply', '--dry-run', '--spec', spec, '--state-dir', directory/'state'], text=True)
    q, w = json.loads((etc/'alloc.json').read_text())['outputs']['recheck/adaptive']['queues']
    assert f'queue num {q} bypass' in rules and f'queue num {w} bypass' in rules
    return spec, rules
