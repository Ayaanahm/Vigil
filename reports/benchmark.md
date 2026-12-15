# Vigil speed

Measured with `vigil bench` on one core of an Intel Xeon @ 2.30 GHz (4 vCPU cloud VM), Python 3.13, no
dependencies. Parse = reading lines into events; detect = all nine rules plus the per-login risk score.

| Input | Lines | Auth events | Parse | Detect | Lines per second, end to end |
|---|---|---|---|---|---|
| Loghub OpenSSH sample, once | 2,000 | 646 | 0.005 s | 0.006 s | 179,000 |
| Same file repeated 500 times | 1,000,000 | 323,000 | 2.5 s | 2.0 s | 221,000 |
| Synthetic app log, 1,500 users, 30 days | 90,582 | 90,582 | 0.45 s | 0.92 s | 66,000 |

The repeated SSH file is a throughput test only (the same four hours stacked 500 times). The app log is
slower per line because every line is JSON and most events are successful logins, which get a geo lookup
and a risk score. At these rates one core keeps up with a few thousand auth events per second, far more
than a single server or a mid-sized company's login service produces.

Memory is bounded by the windows: failures older than 30 minutes (24 hours for the low-and-slow rule)
are dropped, and per-user baselines are a few counters per user. The engine does keep every parsed event
(with its original line) in memory so incidents can quote evidence and the dashboard can draw the timeline,
so a very large archive should be scanned in slices, for example a day at a time.

Reproduce:

```
scripts/fetch_loghub.sh
vigil bench data/OpenSSH_2k.log --year 2026 --repeat 500
vigil simulate --seed 7 --users 1500 --out data/big.jsonl --geo-out data/big-geo.csv
vigil bench data/big.jsonl --geo data/big-geo.csv --trust-asn 64496
```
