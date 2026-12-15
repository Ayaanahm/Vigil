"""vigil: find suspicious logins in SSH and app auth logs."""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from . import __version__
from .detect import Config, Engine
from .geo import GeoDB
from .parsers import parse_file, utc_offset
from .report import _c, state, text_report, use_color


def _engine(args) -> Engine:
    geo = GeoDB.from_csv(args.geo) if getattr(args, "geo", None) else GeoDB()
    return Engine(Config(trusted_asns=frozenset(args.trust_asn or [])), geo)


def _add_input(p: argparse.ArgumentParser) -> None:
    p.add_argument("log", help="auth log: OpenSSH syslog lines (auth.log, secure) or JSON lines")
    p.add_argument("--format", choices=["auto", "ssh", "json"], default="auto")
    p.add_argument("--year", type=int, help="year for syslog timestamps, which have none (default: this year)")
    p.add_argument("--tz", default="UTC", help="time zone of syslog timestamps, e.g. +05:30 (default UTC)")
    p.add_argument("--geo", help="CSV of networks (network,country,city,lat,lon,asn,org) for places and travel")
    p.add_argument("--trust-asn", type=int, action="append", help="AS number to trust, e.g. your company VPN")


def cmd_scan(args) -> int:
    eng = _engine(args)
    events = parse_file(args.log, args.format, args.year, utc_offset(args.tz))
    events.sort(key=lambda e: e.ts)
    eng.run(events)
    if args.json:
        Path(args.json).write_text(json.dumps(state(eng, Path(args.log).name), indent=1))
    sys.stdout.write(text_report(eng, args.log, use_color(), args.limit))
    worst = max((i.severity for i in eng.incidents), key=lambda s: ["low", "medium", "high", "critical"].index(s),
                default=None)
    return 2 if worst in ("high", "critical") and args.fail_on_high else 0


def cmd_watch(args) -> int:
    from .server import Watcher
    eng = _engine(args)
    w = Watcher(args.log, eng, args.format, args.year, utc_offset(args.tz), follow=True)
    color = use_color()
    print(f"watching {args.log}: {len(eng.events):,} events so far, {len(eng.incidents)} incidents. Ctrl-C to stop.")
    seen = {i.id: len(i.event_ids) for i in eng.incidents}
    try:
        while True:
            w.read_available()
            for inc in eng.incidents:
                if inc.id not in seen:
                    sev = _c(f"{inc.severity.upper():8}", inc.severity, color)
                    print(f"{inc.detected_at:%b %d %H:%M:%S}  {sev} {inc.title} [{inc.mitre}]  {inc.reasons[-1]}", flush=True)
                    seen[inc.id] = len(inc.event_ids)
            time.sleep(args.interval)
    except KeyboardInterrupt:
        return 0


def cmd_serve(args) -> int:
    from .server import serve
    serve(args.log, _engine(args), args.host, args.port, args.follow, args.format, args.year, utc_offset(args.tz))
    return 0


def cmd_simulate(args) -> int:
    from .simulate import Simulation
    sim = Simulation(args.seed, users=args.users, days=args.days)
    sim.write(args.out, args.geo_out, args.labels)
    print(f"wrote {args.out}, {args.geo_out}" + (f", {args.labels}" if args.labels else ""))
    print(f"scan it with: vigil scan {args.out} --geo {args.geo_out} --trust-asn 64496")
    return 0


def cmd_demo(args) -> int:
    from .server import serve
    from .simulate import CORP_VPN, Simulation
    folder = Path(args.dir)
    folder.mkdir(parents=True, exist_ok=True)
    log, geo = folder / "demo.jsonl", folder / "demo-geo.csv"
    if not log.exists():
        Simulation(1).write(str(log), str(geo))
        print(f"wrote a labelled synthetic month to {log}")
    eng = Engine(Config(trusted_asns=frozenset({CORP_VPN})), GeoDB.from_csv(geo))
    serve(str(log), eng, args.host, args.port)
    return 0


def cmd_eval(args) -> int:
    from .evaluate import report, run
    seeds = [int(s) for s in args.seeds.split(",")]
    text = report(run(seeds, args.users, args.days))
    if args.out:
        Path(args.out).write_text(text)
    sys.stdout.write(text)
    return 0


def cmd_bench(args) -> int:
    raw = Path(args.log).read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
    from .parsers import JsonParser, SshParser, sniff
    fmt = sniff(raw[0]) if args.format == "auto" else args.format
    lines = raw * args.repeat
    t0 = time.perf_counter()
    parser = JsonParser() if fmt == "json" else SshParser(args.year)
    events = list(parser.parse(lines))
    t1 = time.perf_counter()
    events.sort(key=lambda e: e.ts)
    eng = _engine(args).run(events)
    t2 = time.perf_counter()
    print(json.dumps({"lines": len(lines), "events": len(events), "incidents": len(eng.incidents),
                      "parse_s": round(t1 - t0, 3), "detect_s": round(t2 - t1, 3),
                      "lines_per_s": round(len(lines) / (t2 - t0)), "events_per_s_detect": round(len(events) / (t2 - t1))}))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vigil", description=__doc__)
    ap.add_argument("--version", action="version", version=f"vigil {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("scan", help="analyse a log and print the incidents")
    _add_input(p)
    p.add_argument("--json", help="also write the full results as JSON to this file")
    p.add_argument("--limit", type=int, default=25)
    p.add_argument("--fail-on-high", action="store_true", help="exit 2 if anything high or critical is found")
    p.set_defaults(fn=cmd_scan)

    p = sub.add_parser("watch", help="follow a growing log and print incidents as they open")
    _add_input(p)
    p.add_argument("--interval", type=float, default=1.0)
    p.set_defaults(fn=cmd_watch)

    p = sub.add_parser("serve", help="open the dashboard for a log")
    _add_input(p)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8800)
    p.add_argument("--follow", action="store_true", help="keep reading the log as it grows")
    p.set_defaults(fn=cmd_serve)

    p = sub.add_parser("simulate", help="write a labelled synthetic month of logins with attacks")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--users", type=int, default=150)
    p.add_argument("--days", type=int, default=30)
    p.add_argument("--out", default="data/demo.jsonl")
    p.add_argument("--geo-out", default="data/demo-geo.csv")
    p.add_argument("--labels", help="also write the ground truth to this file")
    p.set_defaults(fn=cmd_simulate)

    p = sub.add_parser("demo", help="generate the synthetic demo month and open the dashboard on it")
    p.add_argument("--dir", default="vigil-demo")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8800)
    p.set_defaults(fn=cmd_demo)

    p = sub.add_parser("eval", help="measure detection on labelled synthetic data")
    p.add_argument("--seeds", default="2,3,4,5,6")
    p.add_argument("--users", type=int, default=150)
    p.add_argument("--days", type=int, default=30)
    p.add_argument("--out")
    p.set_defaults(fn=cmd_eval)

    p = sub.add_parser("bench", help="measure parse and detection speed on a log")
    _add_input(p)
    p.add_argument("--repeat", type=int, default=1, help="repeat the file this many times")
    p.set_defaults(fn=cmd_bench)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
