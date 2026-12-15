"""Turn an Engine's results into the dashboard's JSON and a readable terminal report."""
from __future__ import annotations

import os
import sys
from datetime import datetime, timezone

from .detect import SEVERITY_RANK, Engine, Incident

NICE_MINUTES = [1, 5, 10, 15, 30, 60, 120, 180, 360, 720, 1440]


def _bucket_minutes(start: datetime, end: datetime, target: int = 160) -> int:
    span = max((end - start).total_seconds() / 60, 1)
    for m in NICE_MINUTES:
        if span / m <= target:
            return m
    return NICE_MINUTES[-1]


def timeline(engine: Engine) -> dict:
    if not engine.events:
        return {"start": None, "minutes": 60, "buckets": []}
    start, end = engine.events[0].ts, engine.events[-1].ts
    m = _bucket_minutes(start, end)
    epoch = int(start.timestamp())
    floor = datetime.fromtimestamp(epoch - epoch % (m * 60), tz=timezone.utc)
    n = int((end - floor).total_seconds() // (m * 60)) + 1
    buckets = [{"s": 0, "f": 0, "i": 0} for _ in range(n)]
    for e in engine.events:
        b = buckets[int((e.ts - floor).total_seconds() // (m * 60))]
        b["s" if e.outcome == "success" else "f" if e.outcome == "failure" else "i"] += 1
    return {"start": floor.isoformat(), "minutes": m, "buckets": buckets}


def sort_key(inc: Incident):
    return (-SEVERITY_RANK[inc.severity], -inc.score, inc.detected_at)


def state(engine: Engine, source: str, live: bool = False) -> dict:
    top = sorted(engine.scored, key=lambda s: -s.score)[:40]
    countries: dict[str, int] = {}
    for s in engine.scored:
        countries[s.country] = countries.get(s.country, 0) + 1
    return {
        "source": source,
        "live": live,
        "generated": datetime.now().astimezone().isoformat(timespec="seconds"),
        "summary": engine.summary(),
        "incidents": [i.to_dict() for i in sorted(engine.incidents, key=lambda i: i.detected_at)],
        "timeline": timeline(engine),
        "risky_logins": [s.to_dict() for s in top if s.score > 0],
        "countries": sorted(countries.items(), key=lambda kv: -kv[1])[:12],
    }


# -- terminal ------------------------------------------------------------------------------------
_COLORS = {"critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[33m", "low": "\033[2m"}


def _c(text: str, sev: str, on: bool) -> str:
    return f"{_COLORS[sev]}{text}\033[0m" if on else text


def use_color(stream=sys.stdout) -> bool:
    return stream.isatty() and os.environ.get("NO_COLOR") is None


def text_report(engine: Engine, source: str, color: bool = False, limit: int = 25) -> str:
    s = engine.summary()
    out = [f"vigil: {source}",
           f"  {s['events']:,} auth events from {s['ips']:,} IPs for {s['users']:,} account names"
           + (f", {s['first'][:16]} to {s['last'][:16]} UTC" if s["first"] else ""),
           f"  {s['successes']:,} successful, {s['failures']:,} failed, {s['invalid_user']:,} for names that don't exist",
           f"  {s['incidents']} incidents: " + ", ".join(f"{s['by_severity'].get(k, 0)} {k}"
                                                         for k in ("critical", "high", "medium", "low")), ""]
    incs = sorted(engine.incidents, key=sort_key)
    for inc in incs[:limit]:
        when = inc.detected_at.strftime("%b %d %H:%M")
        out.append(f"  {_c(f'{inc.severity.upper():8}', inc.severity, color)} #{inc.id:<4} {when}  {inc.title}  [{inc.mitre}]")
        out.append(f"           {inc.reasons[-1]}")
        if inc.evidence:
            n, line = inc.evidence[0]
            out.append(f"           line {n}: {line[:110]}")
        out.append("")
    if len(incs) > limit:
        out.append(f"  ... and {len(incs) - limit} more (use --limit or --json)")
    risky = [x for x in engine.scored if x.score >= 30 and not x.learning]
    if risky:
        out.append(f"  Logins worth a look (risk 30 or more): {len(risky)}")
        for x in sorted(risky, key=lambda x: -x.score)[:5]:
            out.append(f"    {x.score:3d}  {x.ts:%b %d %H:%M}  {x.user} from {x.ip} ({x.city}, {x.country}): {'; '.join(x.reasons)}")
    return "\n".join(out).rstrip() + "\n"
