"""Проверка результата сборки без запуска кода целевой архитектуры."""
import json
from pathlib import Path
import sys
import tarfile

plugin, version, arch, archive = sys.argv[1:]
expected = json.loads((Path(plugin) / 'plugin.json').read_text())
if expected['version'] == '@VERSION@':
    expected['version'] = version
expected['arch'] = [arch]
with tarfile.open(archive, 'r:gz') as package:
    manifest = json.load(package.extractfile('plugin.json'))
    assert manifest == expected, 'Манифест не соответствует выбранному дереву steer'
    assert manifest['compat']['steer-api'] == '^1.7'
    assert any(k['name'] == 'recheck' and k.get('queue_handler') for k in manifest['steer']['kinds'])
    assert {'recheck-info', 'recheck-forget'} <= {c['name'] for c in manifest['steer']['commands']}
    for path in ('bin/adapter', 'bin/steer-dpi-live', 'scripts/postinst'):
        entry = package.getmember(path)
        assert entry.isfile() and entry.mode & 0o111, path
    assert {'NOTICE', 'licenses/adapter-GPL-3.0.txt', 'licenses/go-BSD.txt', 'licenses/preset-domains-NOTICE.txt', 'licenses/preset-domains-Apache-2.0.txt'} <= set(package.getnames())
    assert not any(n.split('/')[0] in {'ui-src', 'rpc', 'nft'} for n in package.getnames())
print(f'{archive}: манифест, обработчик очереди, команды панели и файлы проверены')
