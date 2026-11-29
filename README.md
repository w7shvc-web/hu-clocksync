# hu-clocksync

A tool for the [MGU Store](https://github.com/robertnisipeanu/mgu-store) on BMW iDrive 7 (MGU) head units. It sets
the head unit's **system clock** from the internet.

## Why

The iDrive screen can show the right date and time while the head unit's Linux clock is far off (the HMI keeps
its own offset). Every HTTPS connection then fails on certificate dates, and video apps say "No connection to
YouTube" although the car is online. The MGU Store's own log shows `CERT_HAS_EXPIRED ignored … (the clock may be
off)`. Setting the date in the iDrive settings does not reach that clock.

## What it does

- Starts with the head unit. Once the Store's internet uplink is online, it reads the time from **three HTTPS
  sites** (Google, Cloudflare, Apple), then checks again every hour.
- The fetch runs as its own unprivileged internet uid (59417) through `mgu-uplink`, never as root.
- TLS verifies the certificate chain and the host name. Only the certificates' validity dates are skipped,
  because a wrong clock is the very problem. The MGU Store's updater does the same.
- It sets the clock **only** when:
  - all three sites answer and agree within 10 s;
  - the clock is more than 60 s off;
  - the result is no earlier than 2026-11-28 and no more than 5 years later.
- If something else keeps moving the clock away (3 big corrections within a day), it backs off to every 6 hours
  instead of fighting it.
- It never writes the hardware clock (RTC). It never touches coding, firmware or other ECUs.
- Its log is in `/var/opt/hu-clocksync/state/clocksync.log` and in the journal (`journalctl -u hu-clocksync`).

## Install

In the Store: Settings → **Add source** → `w7shvc-web/hu-clocksync` → **Releases**. Install **Clock sync**, then
restart the head unit when asked (a new tool's service starts at the next boot).

## Remove

Remove **Clock sync** in the Store. The service and its files go. The clock stays where it was last set.

## Tests (off the car)

```sh
python3 -I test/test_clocksync.py "$PWD"
python3 -I native/hu-clocksync/clocksync.py check --lease <a lease.json with "dns": ["<server>"]>
python3 -I tools/pack.py "$PWD" dist "https://github.com/w7shvc-web/hu-clocksync/releases/download/catalog/"
```

Use at your own risk. Not made by or affiliated with BMW.
