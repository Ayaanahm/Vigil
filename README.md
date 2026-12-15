# Vigil

Vigil reads SSH and application login logs and finds the logins worth worrying about: brute force,
password spraying, credential stuffing that worked, impossible travel and quiet account takeovers. Each
attack becomes one incident with a plain-English reason, its MITRE ATT&CK technique and the log lines
that prove it, and every successful login gets a 0–100 risk score that shows its arithmetic.

Pure Python standard library, no dependencies. A command-line scanner, a live `tail -f` mode and a
dashboard with a replay of the log.

![Vigil dashboard on the synthetic demo month](docs/dashboard.png)

## Results

**On a labelled synthetic test set** (5 simulated months of a 150-person company, 51,916 auth events,
130 injected attacks; thresholds tuned on a separate seed): 116 of 130 attacks detected, with 0.34 false
alarms a day. Full table: [reports/evaluation.md](reports/evaluation.md).

| Attack | Detected | Median time to detect |
|---|---|---|
| Brute force | 20/20 | 1.5 min |
| Password spraying | 15/15 | 5.3 min |
| Distributed brute force (botnet on one account) | 10/10 | 5.4 min |
| Credential stuffing that succeeds | 15/15 | 2.9 min |
| Stolen password used abroad (impossible travel) | 15/15 | at the login |
| Quiet takeover (one clean login from a new country) | 15/15 | at the login |
| Username enumeration | 15/15 | 0.4 min |
| Low-and-slow brute force (one guess every 20–60 min) | 10/10 | about 14 h |
| **Look-alike takeover** (residential proxy in the victim's own city) | **1/15** | |

The last row is the honest gap. An attacker who logs in from a home connection in the victim's city,
with a normal browser, during working hours, only gets the "new network" and "new device" points (30),
below the alert threshold of 60. Those logins still score higher than 99.7% of normal logins, so a daily
review list of logins scoring 30 or more would have caught all 15 at the cost of about one normal login
a day to look at. That is a review queue, not an alert, and Vigil keeps the two apart.

38 of the 51 false alarms are people using their own privacy VPN, which exits in another country.

**On a real log** (the public [Loghub](https://github.com/logpai/loghub) OpenSSH sample, 2,000 lines
from an internet-facing server): the parser's counts match Loghub's hand-labelled line templates exactly
(532 failures, 113 unknown-account probes, 1 success; the 494 PAM lines that repeat them are skipped).
6 of the 25 source IPs made 567 of the 646 auth events and all 6 opened incidents; the other 19 knocked
1–10 times and stayed quiet. There's no ground truth for this log, so it's a reading, not a score:
[reports/real-log.md](reports/real-log.md).

**Speed**: about 220,000 SSH log lines a second end to end on one core, or 66,000 JSON app-log lines a
second including a geo lookup and risk score per login: [reports/benchmark.md](reports/benchmark.md).

## Quick start

```bash
pip install -e .
vigil demo                      # builds the labelled demo month and opens http://127.0.0.1:8800

scripts/fetch_loghub.sh         # the real SSH sample
vigil scan data/OpenSSH_2k.log --year 2026

vigil scan /var/log/auth.log --tz +05:30          # your own server (syslog times are local, with no year)
vigil watch /var/log/auth.log                     # print incidents as they happen
vigil serve /var/log/auth.log --follow            # live dashboard
vigil eval --seeds 2,3,4,5,6                      # re-run the evaluation
```

Or with Docker: `docker build -t vigil . && docker run -p 8800:8800 vigil`.

`scan` exits 0 by default; with `--fail-on-high` it exits 2 when anything high or critical is found, so
it can gate a cron job or a CI step. `--json out.json` writes everything the dashboard shows.

## What it reads

- **OpenSSH syslog** (`/var/log/auth.log`, `/var/log/secure`, `journalctl -u ssh` exports), classic or
  ISO timestamps. One attempt is counted once: `Accepted`/`Failed` lines are attempts, `message repeated N
  times` is expanded to N, `Invalid user` is a probe of a name that doesn't exist, and the PAM lines that
  echo the same attempt are skipped. Syslog has no year or zone, so `--year` and `--tz` set them; a log that
  crosses New Year moves to the next year by itself.
- **JSON lines** from an app or identity provider. Common field names are recognised (`ts`/`timestamp`/
  `@timestamp`, `user`/`username`/`userPrincipalName`, `ip`/`client_ip`/`sourceIPAddress`, `outcome`/
  `result`/`status`, `user_agent`/`device`).
- **Places** come from a CSV of networks (`network,country,city,lat,lon,asn,org`) passed with `--geo`, so
  any provider's data can be converted to it. Without it, the rules that need places (travel, new country)
  stay off and everything else works.

## How it decides

Nine rules run over sliding windows as events arrive in time order. Hits with the same rule and key are
merged into one incident while they keep coming (30-minute gap, 24 hours for the slow rule), so a
thousand failed passwords from one IP are one incident, not a thousand alerts.

| Rule | Fires when | ATT&CK |
|---|---|---|
| Brute force | one IP fails 8+ times on one account in 10 min | T1110.001 |
| Password spraying | one IP fails on 10+ accounts in 30 min, ~3 tries or fewer each, no account taking most of them | T1110.003 |
| Distributed brute force | one account fails 15+ times from 5+ IPs in 30 min | T1110.001 |
| Success after failures | a login succeeds after 5+ failures on the account or 8+ from that IP, **and** it looks like an attacker (see below) | T1110 |
| Impossible travel | two logins need more than 900 km/h and are 500+ km apart | T1078 |
| Username enumeration | one IP tries 5+ account names that don't exist in 30 min | T1589.001 |
| Unusual login | the login's risk score is 60 or more | T1078 |
| Low-and-slow brute force | one IP fails 20+ times on one account over 24 h without tripping the fast rule | T1110.001 |
| Root password login | `root` logs in with a password instead of a key | T1078.003 |

**The risk score** is a sum of fixed points, each with its sentence, capped at 100:

| Signal | Points |
|---|---|
| first login from this country | 35 |
| country seen in under 5% of this user's logins | 10 |
| network (AS) never used by this user | 15 |
| device or user agent never used by this user | 15 |
| hour this user almost never logs in at (smoothed, under 3%) | 20 |
| 3+ failed logins for the account in the last 30 min | 20 |
| privileged account using a password | 10 |
| too far from the last login to have travelled there | 40 |

A user's first 8 logins only build the baseline. After that, a login that scores 60 or more is not
learned from, so an attacker can't teach the baseline their habits in one go. A new place that keeps
appearing on three different days (a new VPN, a move) is accepted as usual on the third day; the cost is
that an attacker who stays quiet for three days is learned too, after their first two logins were already
flagged.

### Choices that cut false alarms

These came from reading the false alarms on the tuning seed, and each one is a trade-off:

- **A forgotten password isn't an attack.** Five wrong passwords and then the right one, on the user's
  usual device in their usual country, only adds 20 points to the login's score. It becomes a critical
  incident when the IP failed on other accounts too, the failures came from several IPs, or the login came
  from a device and place the user has never used.
- **Hopping between two known places isn't travel.** Home and a person's own VPN are both learned; the
  first hop is flagged and the next ones aren't. Company VPN networks can be trusted outright with
  `--trust-asn`.
- **Spraying needs spread.** An IP that hammers `root` 270 times and tries nine other names once is brute
  force, not spraying.

## The test data

`vigil simulate` writes a month of logins for a made-up company: 150 people in Indian cities plus a few
abroad, office and home networks, phones, the company VPN, typos, a few locked-out mornings, business
trips at realistic flight speeds, and a few people on a personal VPN. On top of that it injects labelled
attacks (the nine kinds in the table above) and constant background scanning. Every IP address is from
the documentation ranges (RFC 5737, RFC 3849) and every AS number from RFC 5398, so nothing points at a
real network; the city coordinates are real so distances are.

`vigil eval` tunes nothing; it replays seeds 2–6, which were not looked at while setting thresholds on
seed 1, and reports detection per attack type, time to detect, false alarms per 10,000 logins, precision
and the risk score's AUC.

## Limits

- Synthetic results flatter any detector. The simulated attackers mostly use new countries, hosting
  networks and scripted user agents. The look-alike row shows what happens when they don't.
- It sees logins only. MFA results, session behaviour after login and endpoint signals would catch what
  the look-alike row misses.
- It keeps every event in memory for evidence and the dashboard; scan very large archives in slices.
- No ground truth exists for the real log, so precision there is unmeasured.

## Layout

```
src/vigil/parsers.py    OpenSSH syslog and JSON-lines parsers
src/vigil/detect.py     the nine rules, windows and incident merging
src/vigil/baseline.py   per-user baselines and the explained risk score
src/vigil/geo.py        CIDR-to-place lookups from a CSV, haversine distance
src/vigil/simulate.py   the labelled synthetic company
src/vigil/evaluate.py   detection, false alarms, timing and AUC
src/vigil/server.py     dashboard server and file follower (standard library http.server)
src/vigil/web/          dashboard (vanilla JS, canvas timeline, replay)
reports/                evaluation, real log, benchmark
```

## License

MIT
