#!/usr/bin/env python3
"""Off-car tests: python3 -I test/test_clocksync.py <repo root>"""
import importlib.util
import json
import os
import sys
import tarfile
import tempfile

root = sys.argv[1]
spec = importlib.util.spec_from_file_location('cs', os.path.join(root, 'native/hu-clocksync/clocksync.py'))
cs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cs)
fails = 0


def ok(cond, what):
    global fails
    print(('ok   ' if cond else 'FAIL ') + what)
    fails += 0 if cond else 1


REAL = 1795917600.0                 # 2026-11-29 01:20 UTC
CAR = REAL + 168 * 86400            # the car's clock: 168 days ahead
H = cs.HOSTS
res = lambda offs: {h: {'offset': o} for h, o in zip(H, offs)}

v, t, n = cs.decide(res([-168 * 86400 + 0.4, -168 * 86400 - 0.2, -168 * 86400 + 1.1]), CAR)
ok(v == 'set' and abs(t - REAL) < 2, 'the car 168 days ahead: set back to the real time (%s)' % n)
v, t, n = cs.decide(res([0.3, -0.5, 1.0]), REAL)
ok(v == 'keep', 'a right clock is kept: ' + n)
v, t, n = cs.decide(res([30, 31, 29]), REAL)
ok(v == 'keep', 'under a minute off is kept')
v, t, n = cs.decide(res([-168 * 86400, -168 * 86400, 5]), CAR)
ok(v == 'fail', 'one site disagreeing changes nothing: ' + n)
r = res([-168 * 86400] * 3)
r[H[1]] = {'error': 'timed out'}
v, t, n = cs.decide(r, CAR)
ok(v == 'fail', 'a site not answering changes nothing: ' + n)
v, t, n = cs.decide(res([-400 * 86400] * 3), CAR)
ok(v == 'fail', 'never before the build date: ' + n)
v, t, n = cs.decide(res([20 * 365 * 86400] * 3), REAL)
ok(v == 'fail', 'never years ahead: ' + n)
v, t, n = cs.decide({H[0]: {'offset': 0}}, REAL)
ok(v == 'fail', 'fewer than three sites changes nothing')

v, t, n = cs.decide(res([0.3, -0.5, 1.0]), REAL)
ok(v == 'keep' and abs(t - REAL - 0.3) < 0.01, 'keep still gives the right time, for the guard')

# the 5-second guard: carries the verified time forward on the boot clock, no internet
ref_true, ref_boot = REAL, 1000.0
ok(cs.guard_target(ref_true, ref_boot, 1600.0, REAL + 600.2) is None, 'the clock still right 10 min later: left alone')
t = cs.guard_target(ref_true, ref_boot, 1640.0, REAL + 640 + 168 * 86400)
ok(t is not None and abs(t - (REAL + 640)) < 1e-6, 'moved 168 days ahead again: put back to the right time')
ok(cs.guard_target(ref_true, ref_boot, 1700.0, REAL + 700 + 30) is None, '30 s off (under GUARD_STEP_S): left alone')
ok(cs.GUARD_S == 5, 'checks every 5 s')

# the packed kit is what the deploy tool checks (sha256 per file, payload paths)
with tempfile.TemporaryDirectory() as d:
    sys.path.insert(0, os.path.join(root, 'tools'))
    import pack
    c, name, data = pack.pack(os.path.join(root, 'native/hu-clocksync'), d)
    with tarfile.open(os.path.join(d, name)) as t:
        names = t.getnames()
        m = json.load(t.extractfile('component.json'))
        payload = t.extractfile('files/clocksync.py').read()
        owners = {(i.uid, i.gid) for i in t.getmembers()}
    ok(names == sorted(names) and 'units/hu-clocksync.service' in names, 'kit layout: ' + ', '.join(names))
    ok(m['files'][0]['sha256'] == pack.sha(payload), 'sha256 of clocksync.py matches')
    ok(m['internet'] is True and m['uids'] == [59417] and m['mguHmi'] == ['ID7'], 'internet uid and ID7 kept')
    ok(owners == {(0, 0)}, 'owner 0:0')
    c2, _, data2 = pack.pack(os.path.join(root, 'native/hu-clocksync'), d)
    ok(data == data2, 'the same tree gives the same bytes')

print('%d failed' % fails)
sys.exit(1 if fails else 0)
