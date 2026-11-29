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
  - Every GUARD_S seconds it compares the system clock with the last verified reading (carried forward on the
    boot clock, no internet): moved by more than GUARD_STEP_S, it is put back at once. On this car something
    else keeps setting the clock 168 days ahead, and the owner chose to keep correcting it.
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

VERSION = '0.3.0'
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
GUARD_S = 5                   # how often the system clock is compared with the last verified reading
GUARD_STEP_S = 60             # moved further than this: put back at once (no internet needed)
SUMMARY_S = 600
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
    """('set', target, note) | ('keep', target, note) | ('fail', None, note) for the sites' results at time now;
    target is the right time at the moment now was read."""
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
        return 'keep', target, 'the clock is right (off by %.1f s)' % off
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
    now, b = time.time(), boot()
    verdict, target, note = decide(results, now)
    if verdict == 'set' and apply:
        before = time.time()
        time.clock_settime(time.CLOCK_REALTIME, target + (time.time() - now))
        log('set the clock: ' + note + ' (was %s)' % iso(before))
    else:
        log(('would set: ' if verdict == 'set' else '') + note)
    return verdict, target, b


RECMGR = '/etc/recmgr-restartlist.conf'
RECMGR_AT_BOOT = '/var/opt/mgu-deploy/recmgr-at-boot.json'
BOOT_ID = '/proc/sys/kernel/random/boot_id'


def note_recmgr_at_boot(log, skew, recmgr=RECMGR, at_boot=RECMGR_AT_BOOT, boot_id_file=BOOT_ID, now=None, up=None):
    """mgu-deploy decides whether BMW's recmgr loaded its restart list at this boot by comparing the list's mtime
    with btime (now - uptime). The list was last written while the clock was skew seconds ahead, so its mtime looks
    later than this boot and every tool shows "takes effect after reboot", at every boot. mgu-deploy trusts its own
    copy of the list as loaded at boot when one names this boot (recmgrLoaded, recmgr-at-boot.json): write that
    copy, exactly as mgu-deploy's noteRecmgrAtBoot would, but only when the list's mtime corrected by skew is
    before this boot (so the list really is the one recmgr read). Returns a note, or None when nothing was done."""
    try:
        if skew < 86400:
            return None
        st = os.stat(recmgr)
        now = time.time() if now is None else now
        up = boot() if up is None else up
        btime = now - up
        if st.st_mtime <= now + 3600:
            return None                     # not written by the wrong clock: mgu-deploy's own check works
        if st.st_mtime - skew >= btime - 1:
            return None                     # written during this boot: not what recmgr loaded
        with open(boot_id_file) as f:
            bid = f.read().strip()
        try:
            with open(at_boot) as f:
                if json.load(f).get('boot') == bid:
                    return None             # mgu-deploy (or we) already have this boot's copy
        except (OSError, ValueError, AttributeError):
            pass
        with open(recmgr, encoding='utf-8') as f:
            text = f.read()
        tmp = at_boot + '.tmp-%d' % os.getpid()
        with open(tmp, 'w') as f:
            f.write(json.dumps({'boot': bid, 'text': text}, separators=(',', ':')) + '\n')
        os.chmod(tmp, 0o644)
        os.replace(tmp, at_boot)
        msg = ('recmgr list written by the wrong clock (%s): noted it as loaded at this boot for mgu-deploy'
               % iso(st.st_mtime))
        log(msg)
        return msg
    except (OSError, ValueError) as e:
        log('recmgr note skipped: %s' % e)
        return None


def boot():
    """Seconds since boot, counting suspend; never moved by clock changes."""
    return time.clock_gettime(getattr(time, 'CLOCK_BOOTTIME', time.CLOCK_MONOTONIC))


def guard_target(ref_true, ref_boot, boot_now, wall_now):
    """The right time now from the last verified reading, if the system clock has been moved away from it."""
    expected = ref_true + (boot_now - ref_boot)
    return expected if abs(wall_now - expected) > GUARD_STEP_S else None


def run(lease):
    log = Log(os.path.join(STATE, 'clocksync.log'))
    log('hu-clocksync %s starting (guard every %d s)' % (VERSION, GUARD_S))
    ok, why = uid_free(UID)
    if not ok:
        log('stopping: ' + why + '; nothing changed')
        while True:
            time.sleep(OK_S)
    ref = None                 # (true time, boot()) of the last internet reading all sites agreed on
    next_check = 0.0
    waiting = False
    resets, summary_at = 0, boot()
    skew = 0.0                 # how far ahead the wrong clock is (seconds), once seen
    while True:
        b = boot()
        if b >= next_check:
            if not lease_ready(lease):
                if not waiting:
                    log('waiting for the internet uplink (%s)' % lease)
                    waiting = True
                next_check = b + WAIT_S
            else:
                waiting = False
                try:
                    before = time.time()
                    verdict, true_now, at = once(log, lease, apply=True)
                    if verdict == 'fail':
                        next_check = boot() + RETRY_S
                    else:
                        ref = (true_now, at)
                        next_check = boot() + OK_S
                        if verdict == 'set':
                            skew = max(skew, before - true_now)
                            note_recmgr_at_boot(log, skew)
                except Exception as e:  # noqa: BLE001: never crash-loop; try again later
                    log('sync failed: %s' % e)
                    next_check = boot() + RETRY_S
        if ref:
            target = guard_target(ref[0], ref[1], boot(), time.time())
            if target is not None:
                was = time.time()
                time.clock_settime(time.CLOCK_REALTIME, target)
                resets += 1
                skew = max(skew, was - target)
                if resets == 1:
                    log('the clock was moved to %s; put back to %s' % (iso(was), iso(target)))
                note_recmgr_at_boot(log, skew)
        if boot() - summary_at >= SUMMARY_S:
            if resets:
                log('put the clock back %d times in the last %d min' % (resets, SUMMARY_S // 60))
            resets, summary_at = 0, boot()
        time.sleep(GUARD_S)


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
