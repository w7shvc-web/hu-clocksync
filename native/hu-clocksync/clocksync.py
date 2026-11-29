#!/usr/bin/env python3
"""hu-clocksync: sets a BMW iDrive 7 head unit's (MGU) system clock from the internet.

The head unit's Linux clock can be far off while the HMI shows the right time (the HMI keeps its own offset), and
every TLS connection then fails on certificate dates. This service reads the time from three HTTPS sites, as an
unprivileged internet uid through mgu-uplink, and sets the system clock only when all three agree.

    clocksync.py run      the service (root): wait for the uplink, sync, then check every hour
    clocksync.py check    one look (root or not): print what it would do, change nothing
    clocksync.py fetch    the child (the internet uid): print each site's offset as JSON

Safety:
  - TLS verifies the chain against the CA bundle and the host name; only the certificates' validity dates are not
    checked (OpenSSL's X509_V_FLAG_NO_CHECK_TIME), since the clock being wrong is the very problem. The MGU Store's
    updater does the same.
  - All three sites must answer and agree within AGREE_S seconds, else nothing changes.
  - Never sets a time before BUILT or more than MAX_YEARS after it; never steps for less than MIN_STEP_S.
  - If the clock keeps being moved away again (FIGHT_MAX big corrections within a day), it backs off to every
    BACKOFF_S and says so, instead of fighting whatever sets it.
  - Writes nothing but its own log; never touches the hardware clock (RTC).
"""
import email.utils
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import time

VERSION = '0.1.0'
BUILT = 1795824000            # 2026-11-28 00:00:00 UTC: no correct time is earlier than this build
MAX_YEARS = 5
HOSTS = ('www.google.com', 'www.cloudflare.com', 'www.apple.com')  # each answers HEAD / with a fresh Date
# (api.github.com and github.com were tried: their Date is often 8-10 s old, from a cache)
UID = 59417                   # the internet uid (component.json "uids"); must not belong to anything else
LEASE = '/run/mgu-uplink/lease.json'
CA = '/var/opt/mgu-python/current/ssl/cacert.pem'
STATE = '/var/opt/hu-clocksync/state'
LOG_MAX = 256 * 1024
NO_CHECK_TIME = 0x200000      # OpenSSL's X509_V_FLAG_NO_CHECK_TIME
AGREE_S = 10
MIN_STEP_S = 60
OK_S = 3600
RETRY_S = 300
WAIT_S = 30
FIGHT_DAY_S = 86400
FIGHT_BIG_S = 86400
FIGHT_MAX = 3
BACKOFF_S = 6 * 3600
TIMEOUT_S = 10


def iso(t):
    return time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(t))


class Log:
    def __init__(self, path=None):
        self.path = path

    def __call__(self, msg):
        line = msg
        print(line, flush=True)  # the journal adds its own (wrong while the clock is) time
        if not self.path:
            return
        try:
            os.makedirs(os.path.dirname(self.path), mode=0o755, exist_ok=True)
            if os.path.exists(self.path) and os.path.getsize(self.path) > LOG_MAX:
                os.replace(self.path, self.path + '.1')
            with open(self.path, 'a') as f:
                f.write(iso(time.time()) + ' ' + line + '\n')
        except OSError:
            pass


# ---------------------------------------------------------------- the child: DNS through the lease, HTTPS Date

def lease_servers(lease):
    try:
        with open(lease) as f:
            return [s for s in json.load(f).get('dns', []) if isinstance(s, str)]
    except (OSError, ValueError, AttributeError):
        return []


def _skip_name(b, i):
    while True:
        n = b[i]
        if n & 0xc0 == 0xc0:
            return i + 2
        if n == 0:
            return i + 1
        i += n + 1


def resolve_a(host, servers, timeout=3):
    """A records of host from the uplink's DNS servers (the unit's own resolver does not reach the internet)."""
    qid = os.urandom(2)
    q = (qid + b'\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00'
         + b''.join(bytes([len(p)]) + p for p in host.encode('idna').split(b'.'))
         + b'\x00\x00\x01\x00\x01')
    err = 'no DNS server in the lease'
    for srv in servers:
        h, _, p = srv.rpartition(':') if srv.count(':') == 1 else (srv, '', '')
        addr = (h, int(p)) if p else (srv, 53)
        s = socket.socket(socket.AF_INET6 if ':' in addr[0] else socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.settimeout(timeout)
            s.sendto(q, addr)
            r = s.recv(4096)
            while r[:2] != qid:
                r = s.recv(4096)
            if r[3] & 15:
                err = '%s: rcode %d' % (srv, r[3] & 15)
                continue
            i = _skip_name(r, 12) + 4
            ips = []
            for _ in range(struct.unpack_from('>H', r, 6)[0]):
                i = _skip_name(r, i)
                typ, cls, _ttl, ln = struct.unpack_from('>HHIH', r, i)
                i += 10
                if typ == 1 and cls == 1 and ln == 4:
                    ips.append(socket.inet_ntoa(r[i:i + 4]))
                i += ln
            if ips:
                return ips
            err = '%s: no A record' % srv
        except (OSError, IndexError, struct.error, ValueError) as e:
            err = '%s: %s' % (srv, e)
        finally:
            s.close()
    raise OSError('DNS for %s: %s' % (host, err))


def tls_ctx():
    ctx = ssl.create_default_context(cafile=CA if os.path.isfile(CA) else None)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.verify_flags |= NO_CHECK_TIME
    return ctx


def server_offset(host, addrs, ctx):
    """(server time - our clock) in seconds, from the Date header of a HEAD over verified TLS."""
    last = None
    for ip in addrs[:2]:
        try:
            with socket.create_connection((ip, 443), timeout=TIMEOUT_S) as raw:
                with ctx.wrap_socket(raw, server_hostname=host) as s:
                    t0 = time.time()
                    s.sendall(('HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: hu-clocksync/%s\r\n'
                               'Connection: close\r\n\r\n' % (host, VERSION)).encode())
                    head = b''
                    while b'\r\n\r\n' not in head and len(head) < 65536:
                        b = s.recv(4096)
                        if not b:
                            break
                        head += b
                    t1 = time.time()
            for line in head.split(b'\r\n')[1:]:
                k, _, v = line.partition(b':')
                if k.strip().lower() == b'date':
                    d = email.utils.parsedate_to_datetime(v.strip().decode('ascii'))
                    # Date has whole seconds: the server's clock read somewhere in that second, during the round trip
                    return d.timestamp() + 0.5 - (t0 + t1) / 2
            raise OSError('no Date header')
        except (OSError, ValueError, TypeError) as e:
            last = e
    raise OSError(str(last))


def fetch(lease):
    servers = lease_servers(lease)
    use_system = os.environ.get('HU_CLOCKSYNC_SYSTEM_DNS') == '1'  # tests off the car only
    ctx = tls_ctx()
    out = {}
    for host in HOSTS:
        try:
            if use_system:
                addrs = [a[4][0] for a in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)]
            else:
                addrs = resolve_a(host, servers)
            out[host] = {'offset': round(server_offset(host, addrs, ctx), 3)}
        except Exception as e:  # noqa: BLE001: each site's failure is reported, never raised
            out[host] = {'error': str(e)[:200]}
    return out


# ---------------------------------------------------------------- the decision (pure, tested)

def decide(results, now):
    """('set', target, note) | ('keep', None, note) | ('fail', None, note) for the sites' results at time now."""
    bad = ['%s: %s' % (h, r.get('error', 'no answer')) for h, r in results.items() if 'offset' not in r]
    if bad or len(results) != len(HOSTS):
        return 'fail', None, 'not every site answered (' + '; '.join(bad or ['missing']) + ')'
    offs = sorted(r['offset'] for r in results.values())
    spread = offs[-1] - offs[0]
    if spread > AGREE_S:
        return 'fail', None, 'the sites disagree by %.1f s: %s' % (spread, offs)
    off = offs[len(offs) // 2]
    target = now + off
    if target < BUILT or target > BUILT + MAX_YEARS * 365.25 * 86400:
        return 'fail', None, 'the sites say %s, outside what this build accepts' % iso(target)
    if abs(off) < MIN_STEP_S:
        return 'keep', None, 'the clock is right (off by %.1f s)' % off
    return 'set', target, 'the clock is off by %.0f s (%.1f days): %s -> %s' % (off, off / 86400, iso(now), iso(target))


# ---------------------------------------------------------------- root side

def uid_free(uid):
    try:
        with open('/etc/passwd') as f:
            for line in f:
                p = line.split(':')
                if len(p) > 2 and p[2] == str(uid):
                    return False, 'uid %d belongs to %s in /etc/passwd' % (uid, p[0])
    except OSError:
        pass
    for pid in os.listdir('/proc'):
        if not pid.isdigit():
            continue
        try:
            with open('/proc/%s/status' % pid) as f:
                for line in f:
                    if line.startswith('Uid:'):
                        if str(uid) in line.split()[1:]:
                            return False, 'uid %d is used by process %s' % (uid, pid)
                        break
        except OSError:
            pass
    return True, ''


def run_child(lease):
    me = os.path.abspath(__file__)
    kw = {}
    if os.geteuid() == 0:
        kw = dict(user=UID, group=UID, extra_groups=[])
    r = subprocess.run([sys.executable, '-I', me, 'fetch', '--lease', lease], capture_output=True, timeout=120,
                       cwd='/', env={'PATH': '/usr/bin:/bin'}, **kw)
    if r.returncode != 0:
        raise OSError('fetch exited %d: %s' % (r.returncode, r.stderr.decode(errors='replace')[-300:]))
    return json.loads(r.stdout.decode())


def lease_ready(lease):
    return bool(lease_servers(lease))


def once(log, lease, apply):
    results = run_child(lease)
    now = time.time()
    verdict, target, note = decide(results, now)
    if verdict == 'set' and apply:
        before = time.time()
        time.clock_settime(time.CLOCK_REALTIME, target + (time.time() - now))
        log('set the clock: ' + note + ' (was %s)' % iso(before))
    else:
        log(('would set: ' if verdict == 'set' else '') + note)
    return verdict, target, now


def run(lease):
    log = Log(os.path.join(STATE, 'clocksync.log'))
    log('hu-clocksync %s starting' % VERSION)
    ok, why = uid_free(UID)
    if not ok:
        log('stopping: ' + why + '; nothing changed')
        while True:
            time.sleep(OK_S)
    big = []
    waiting = False
    while True:
        if not lease_ready(lease):
            if not waiting:
                log('waiting for the internet uplink (%s)' % lease)
                waiting = True
            time.sleep(WAIT_S)
            continue
        waiting = False
        try:
            verdict, target, now = once(log, lease, apply=True)
        except Exception as e:  # noqa: BLE001: never crash-loop; try again later
            log('sync failed: %s' % e)
            time.sleep(RETRY_S)
            continue
        if verdict == 'fail':
            time.sleep(RETRY_S)
            continue
        if verdict == 'set' and abs(target - now) >= FIGHT_BIG_S:
            mono = time.monotonic()
            big = [m for m in big if mono - m < FIGHT_DAY_S] + [mono]
            if len(big) >= FIGHT_MAX:
                log('the clock was moved away %d times within a day: something else sets it; '
                    'checking only every %d h now' % (len(big), BACKOFF_S // 3600))
                time.sleep(BACKOFF_S)
                continue
        time.sleep(OK_S)


def main(argv):
    lease = LEASE
    if '--lease' in argv:
        lease = argv[argv.index('--lease') + 1]
    cmd = argv[1] if len(argv) > 1 else ''
    if cmd == 'fetch':
        print(json.dumps(fetch(lease)))
        return 0
    if cmd == 'check':
        once(Log(), lease, apply=False)
        return 0
    if cmd == 'run':
        run(lease)
        return 0
    print(__doc__)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
