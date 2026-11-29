#!/usr/bin/env python3
"""Packs native/hu-clocksync into a Store tool kit and writes catalog.json, as mgu-store's `deploy/hu artifact`
does: component.json (sha256 per file, units by name), files/<path>, units/<name>, sorted, owner 0:0, one mtime.

    python3 -I tools/pack.py <repo root> <out dir> [<artifact base url>]
"""
import gzip
import hashlib
import io
import json
import os
import sys
import tarfile

KEEP = ('mguHmi', 'mguProvides', 'keepRunning', 'crashNames', 'postInstall', 'check', 'activate', 'deactivate')
MTIME = 1795824000  # fixed: the same tree gives the same bytes


def sha(b):
    return hashlib.sha256(b).hexdigest()


def pack(comp_dir, out_dir):
    c = json.load(open(os.path.join(comp_dir, 'component.json')))
    entries, files, units = [], [], []
    for f in c.get('files', []):
        data = open(os.path.join(comp_dir, f.get('from', f['path'])), 'rb').read()
        entries.append(('files/' + f['path'], data, int(f['mode'], 8)))
        files.append({'path': f['path'], 'mode': f['mode'], 'sha256': sha(data)})
    for u in c.get('units', []):
        data = open(os.path.join(comp_dir, u.get('from', u['name'])), 'rb').read()
        entries.append(('units/' + u['name'], data, 0o644))
        units.append({'name': u['name']})
    m = {'id': c['id'], 'kind': c['kind'], 'version': c['version'], 'title': c.get('title', c['id']),
         'description': c.get('description', ''), 'files': files, 'units': units, 'enable': c.get('enable', []),
         'recmgr': c.get('recmgr', []), 'restart': c.get('restart', [])}
    if 'internet' in c:
        m['internet'] = c['internet']
        m['uids'] = c['uids']
    for k in KEEP:
        if k in c:
            m[k] = c[k]
    entries.append(('component.json', (json.dumps(m, indent=2) + '\n').encode(), 0o644))
    entries.sort(key=lambda e: e[0])
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.USTAR_FORMAT) as t:
        for name, data, mode in entries:
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode, ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = len(data), mode, MTIME, 0, 0, '', ''
            t.addfile(ti, io.BytesIO(data))
    gz = io.BytesIO()
    with gzip.GzipFile(fileobj=gz, mode='wb', mtime=0, filename='') as g:
        g.write(buf.getvalue())
    data = gz.getvalue()
    os.makedirs(out_dir, exist_ok=True)
    name = '%s@%s.tgz' % (c['id'], c['version'])
    open(os.path.join(out_dir, name), 'wb').write(data)
    return c, name, data


def main(argv):
    root, out = argv[1], argv[2]
    base = argv[3] if len(argv) > 3 else ''
    c, name, data = pack(os.path.join(root, 'native', 'hu-clocksync'), out)
    entry = {'id': c['id'], 'kind': 'tool', 'title': c['title'], 'description': c['description'],
             'version': c['version'],
             'artifact': {'name': name, 'size': len(data), 'sha256': sha(data), 'url': base + name},
             'requires': c.get('requires', {}), 'uninstallable': c.get('uninstallable', True),
             'mguHmi': c.get('mguHmi', ['ID7'])}
    with open(os.path.join(out, 'catalog.json'), 'w') as f:
        json.dump({'schema': 2, 'components': [entry]}, f, indent=2)
        f.write('\n')
    print('%s %d bytes sha256 %s' % (name, len(data), sha(data)))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
