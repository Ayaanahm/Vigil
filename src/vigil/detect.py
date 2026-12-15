"""The detection engine: nine rules over sliding windows plus a per-user risk score.

Events must arrive in time order (the CLI sorts files; `watch` reads them as sshd writes them).
Every rule hit is merged into an open incident with the same rule and key while hits keep coming
within the rule's gap, so one attack is one incident, not hundreds of alerts.
"""
from __future__ import annotations

import statistics
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .baseline import Profiles, RiskResult
from .events import FAILURE, INVALID_USER, SUCCESS, LoginEvent
from .geo import GeoDB, km_between

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

RULES = {
    "brute_force": ("Brute force on one account", "T1110.001"),
    "password_spray": ("Password spraying", "T1110.003"),
    "distributed_brute_force": ("Distributed brute force on one account", "T1110.001"),
    "success_after_failures": ("Login succeeded after repeated failures", "T1110"),
    "impossible_travel": ("Impossible travel", "T1078"),
    "user_enumeration": ("Username enumeration", "T1589.001"),
    "risky_login": ("Unusual login for this user", "T1078"),
    "root_password_login": ("Root logged in with a password", "T1078.003"),
    "slow_brute_force": ("Low-and-slow brute force", "T1110.001"),
}


@dataclass
class Config:
    brute_failures: int = 8
    brute_window: timedelta = timedelta(minutes=10)
    spray_users: int = 10
    spray_max_median_tries: float = 3
    spray_max_top_share: float = 0.6   # one account taking most of the tries is brute force, not spraying
    spray_window: timedelta = timedelta(minutes=30)
    dist_ips: int = 5
    dist_failures: int = 15
    dist_window: timedelta = timedelta(minutes=30)
    saf_user_failures: int = 5
    saf_ip_failures: int = 8
    saf_window: timedelta = timedelta(minutes=30)
    travel_kmh: float = 900
    travel_min_km: float = 500
    enum_invalid_users: int = 5
    enum_window: timedelta = timedelta(minutes=30)
    risk_threshold: int = 60
    slow_failures: int = 20
    slow_window: timedelta = timedelta(hours=24)
    merge_gap: timedelta = timedelta(minutes=30)
    trusted_asns: frozenset[int] = frozenset()   # e.g. the company VPN: no travel or new-network signals
    privileged_users: frozenset[str] = frozenset({"root", "admin", "administrator"})
    max_evidence: int = 12


@dataclass
class Incident:
    id: int
    rule: str
    severity: str
    key: str
    first: datetime
    last: datetime
    detected_at: datetime
    reasons: list[str]
    users: set[str] = field(default_factory=set)
    ips: set[str] = field(default_factory=set)
    event_ids: list[int] = field(default_factory=list)
    evidence: list[tuple[int, str]] = field(default_factory=list)
    score: int = 0
    _ids: set[int] = field(default_factory=set, repr=False)

    @property
    def title(self) -> str:
        return RULES[self.rule][0]

    @property
    def mitre(self) -> str:
        return RULES[self.rule][1]

    def to_dict(self) -> dict:
        return {
            "id": self.id, "rule": self.rule, "title": self.title, "mitre": self.mitre, "severity": self.severity,
            "key": self.key, "first": self.first.isoformat(), "last": self.last.isoformat(),
            "detected_at": self.detected_at.isoformat(), "reasons": self.reasons, "users": sorted(self.users),
            "ips": sorted(self.ips), "events": len(self.event_ids), "score": self.score,
            "evidence": [{"line": n, "text": t} for n, t in self.evidence],
        }


@dataclass
class ScoredLogin:
    event_id: int
    ts: datetime
    user: str
    ip: str
    country: str
    city: str
    score: int
    reasons: list[str]
    learning: bool

    def to_dict(self) -> dict:
        return {"event_id": self.event_id, "ts": self.ts.isoformat(), "user": self.user, "ip": self.ip,
                "country": self.country, "city": self.city, "score": self.score, "reasons": self.reasons,
                "learning": self.learning}


class _Window:
    """Events for one key inside a time window, with a running count of a second field."""

    __slots__ = ("items", "counts")

    def __init__(self):
        self.items: deque[tuple[datetime, int, str]] = deque()
        self.counts: Counter[str] = Counter()

    def add(self, ts: datetime, eid: int, what: str, span: timedelta) -> None:
        self.items.append((ts, eid, what))
        self.counts[what] += 1
        self.prune(ts, span)

    def prune(self, now: datetime, span: timedelta) -> None:
        edge = now - span
        while self.items and self.items[0][0] < edge:
            _, _, what = self.items.popleft()
            self.counts[what] -= 1
            if not self.counts[what]:
                del self.counts[what]

    def __len__(self) -> int:
        return len(self.items)


def _mins(a: datetime, b: datetime) -> str:
    m = (b - a).total_seconds() / 60
    return f"{m:.0f} minutes" if m >= 1.5 else ("1 minute" if m >= 0.5 else "under a minute")


class Engine:
    def __init__(self, config: Config | None = None, geo: GeoDB | None = None):
        self.cfg = config or Config()
        self.geo = geo or GeoDB()
        self.profiles = Profiles(self.cfg, self.geo)
        self.events: list[LoginEvent] = []
        self.incidents: list[Incident] = []
        self.scored: list[ScoredLogin] = []
        self._open: dict[tuple[str, str], Incident] = {}
        self._pair = defaultdict(_Window)       # (ip, user) failures, brute-force window
        self._pair_slow = defaultdict(_Window)  # (ip, user) failures, 24 h
        self._ip = defaultdict(_Window)         # ip -> failed users, 30 min
        self._user = defaultdict(_Window)       # user -> failing ips, 30 min
        self._enum = defaultdict(_Window)       # ip -> invalid user names, 30 min
        self._last_success: dict[str, tuple[datetime, str, int]] = {}
        self.counts = Counter()

    # -- incidents -----------------------------------------------------------------------------
    def _hit(self, rule: str, key: str, ev: LoginEvent, eids: list[int], severity: str, reason: str,
             gap: timedelta | None = None, score: int = 0) -> Incident:
        gap = gap or self.cfg.merge_gap
        inc = self._open.get((rule, key))
        if inc is None or ev.ts - inc.last > gap:
            first = self.events[eids[0]].ts if eids else ev.ts
            inc = Incident(len(self.incidents) + 1, rule, severity, key, first, ev.ts, ev.ts, [reason])
            self.incidents.append(inc)
            self._open[(rule, key)] = inc
        else:
            inc.last = ev.ts
            if SEVERITY_RANK[severity] > SEVERITY_RANK[inc.severity]:
                inc.severity = severity
            if reason != inc.reasons[-1] and len(inc.reasons) < 6:
                inc.reasons.append(reason)
            elif reason != inc.reasons[-1]:
                inc.reasons[-1] = reason  # keep the latest summary (counts grow as the attack goes on)
        for eid in eids:
            if eid in inc._ids:
                continue
            e = self.events[eid]
            inc._ids.add(eid)
            inc.event_ids.append(eid)
            inc.users.add(e.user)
            inc.ips.add(e.ip)
            if len(inc.evidence) < self.cfg.max_evidence:
                inc.evidence.append((e.line, e.raw))
        inc.score = max(inc.score, score)
        return inc

    def _ids(self, rule: str, key: str, ev: LoginEvent, items, eid: int) -> list[int]:
        """The whole window when an incident opens; only the new event while it's already open."""
        inc = self._open.get((rule, key))
        gap = self.cfg.slow_window if rule == "slow_brute_force" else self.cfg.merge_gap
        if inc is not None and ev.ts - inc.last <= gap:
            return [eid]
        return [i for _, i, _ in items]

    # -- main loop -----------------------------------------------------------------------------
    def feed(self, ev: LoginEvent) -> list[Incident]:
        eid = len(self.events)
        self.events.append(ev)
        self.counts[ev.outcome] += 1
        touched: list[Incident] = []
        if ev.outcome == FAILURE:
            touched += self._on_failure(ev, eid)
        elif ev.outcome == INVALID_USER:
            touched += self._on_invalid(ev, eid)
        elif ev.outcome == SUCCESS:
            touched += self._on_success(ev, eid)
        if not ev.valid_user and ev.outcome == FAILURE:
            touched += self._on_invalid(ev, eid)
        self.counts["incidents"] = len(self.incidents)
        return touched

    def run(self, events) -> Engine:
        for ev in events:
            self.feed(ev)
        return self

    def _on_failure(self, ev: LoginEvent, eid: int) -> list[Incident]:
        c, out = self.cfg, []
        pair = (ev.ip, ev.user)

        w = self._pair[pair]
        w.add(ev.ts, eid, ev.user, c.brute_window)
        if len(w) >= c.brute_failures:
            first = w.items[0][0]
            sev = "high" if len(w) >= 5 * c.brute_failures else "medium"
            out.append(self._hit("brute_force", f"{ev.ip} -> {ev.user}", ev, self._ids("brute_force", f"{ev.ip} -> {ev.user}", ev, w.items, eid), sev,
                                 f"{ev.ip} failed {len(w)} logins as '{ev.user}' in {_mins(first, ev.ts)}", score=55))

        s = self._pair_slow[pair]
        s.add(ev.ts, eid, ev.user, c.slow_window)
        if len(s) >= c.slow_failures and ("brute_force", f"{ev.ip} -> {ev.user}") not in self._open:
            first = s.items[0][0]
            hours = (ev.ts - first).total_seconds() / 3600
            out.append(self._hit("slow_brute_force", f"{ev.ip} -> {ev.user}", ev, self._ids("slow_brute_force", f"{ev.ip} -> {ev.user}", ev, s.items, eid), "medium",
                                 f"{ev.ip} failed {len(s)} logins as '{ev.user}' over {hours:.1f} hours, never fast enough "
                                 f"to trip the {c.brute_failures}-in-{int(c.brute_window.total_seconds() // 60)}-minute rule",
                                 gap=c.slow_window, score=50))

        ipw = self._ip[ev.ip]
        ipw.add(ev.ts, eid, ev.user, c.spray_window)
        if len(ipw.counts) >= c.spray_users:
            median = statistics.median(ipw.counts.values())
            top = max(ipw.counts.values()) / len(ipw)
            if median <= c.spray_max_median_tries and top <= c.spray_max_top_share:
                out.append(self._hit("password_spray", ev.ip, ev, self._ids("password_spray", ev.ip, ev, ipw.items, eid), "high",
                                     f"{ev.ip} tried {len(ipw.counts)} different accounts in "
                                     f"{_mins(ipw.items[0][0], ev.ts)}, about {median:g} {'try' if median == 1 else 'tries'} each", score=70))

        uw = self._user[ev.user]
        uw.add(ev.ts, eid, ev.ip, c.dist_window)
        if len(uw.counts) >= c.dist_ips and len(uw) >= c.dist_failures:
            out.append(self._hit("distributed_brute_force", ev.user, ev, self._ids("distributed_brute_force", ev.user, ev, uw.items, eid), "high",
                                 f"'{ev.user}' failed {len(uw)} times from {len(uw.counts)} different IPs in "
                                 f"{_mins(uw.items[0][0], ev.ts)}", score=65))
        return out

    def _on_invalid(self, ev: LoginEvent, eid: int) -> list[Incident]:
        c = self.cfg
        w = self._enum[ev.ip]
        if ev.outcome == INVALID_USER or ev.user not in w.counts:
            w.add(ev.ts, eid, ev.user, c.enum_window)
        if len(w.counts) >= c.enum_invalid_users:
            names = ", ".join(sorted(w.counts)[:5])
            return [self._hit("user_enumeration", ev.ip, ev, self._ids("user_enumeration", ev.ip, ev, w.items, eid), "low",
                              f"{ev.ip} probed {len(w.counts)} account names that don't exist ({names}"
                              f"{', ...' if len(w.counts) > 5 else ''})", score=30)]
        return []

    def _on_success(self, ev: LoginEvent, eid: int) -> list[Incident]:
        c, out = self.cfg, []
        place = self.geo.lookup(ev.ip)

        # recent failures for this user and this IP (windows are pruned to "now" first)
        uw, ipw = self._user.get(ev.user), self._ip.get(ev.ip)
        if uw:
            uw.prune(ev.ts, c.saf_window)
        if ipw:
            ipw.prune(ev.ts, c.saf_window)
        user_fail = len(uw) if uw else 0
        ip_fail = len(ipw) if ipw else 0

        travel = None
        prev = self._last_success.get(ev.user)
        trusted = place.asn in c.trusted_asns
        # A person's own VPN or a second home is part of their baseline: two places the user logs in
        # from all the time can't be impossible travel.
        if prev and not trusted and not self.profiles.usual_place(ev.user, place):
            pts, pip, peid = prev
            pplace = self.geo.lookup(pip)
            # Hopping between two places the user has both been seen at (home and their own VPN) was
            # already flagged the first time; flagging every hop would bury real alerts.
            both_known = self.profiles.known_place(ev.user, place) and self.profiles.known_place(ev.user, pplace)
            if pplace.asn not in c.trusted_asns and not both_known:
                km = km_between(pplace, place)
                hours = max((ev.ts - pts).total_seconds() / 3600, 1 / 60)
                if km == km and km > c.travel_min_km and km / hours > c.travel_kmh:
                    travel = (km, hours, pplace, peid)

        familiar = self.profiles.familiar(ev, place)
        ip_accounts = len(ipw.counts) if ipw else 0
        risk: RiskResult = self.profiles.score(ev, place, user_fail, travel is not None)
        self.scored.append(ScoredLogin(eid, ev.ts, ev.user, ev.ip, place.country, place.city, risk.score,
                                       risk.reasons, risk.learning))

        # Five wrong passwords then the right one is also what a person who forgot their password looks
        # like. Raise it when the failures came from an IP that tried other accounts too, or the
        # successful login came from a network or device this user has never used.
        attacker_like = not familiar or ip_accounts >= 5 or (uw is not None and len(uw.counts) >= 2)
        if attacker_like and (user_fail >= c.saf_user_failures or ip_fail >= c.saf_ip_failures):
            ids = sorted({i for _, i, _ in (uw.items if uw else [])} | {i for _, i, _ in (ipw.items if ipw else [])})[-40:]
            mins = int(c.saf_window.total_seconds() // 60)
            if user_fail and ip_fail and ip_accounts <= 1:
                why = f"'{ev.user}' logged in from {ev.ip} right after {user_fail} failed logins in {mins} minutes"
            elif user_fail >= c.saf_user_failures:
                why = (f"'{ev.user}' logged in from {ev.ip} after {user_fail} failed logins for the account in {mins} minutes"
                       + (f", {ip_fail} of them from this IP" if ip_fail else ""))
            else:
                why = (f"'{ev.user}' logged in from {ev.ip}, an IP that had just failed {ip_fail} logins on "
                       f"{ip_accounts} accounts in {mins} minutes")
            out.append(self._hit("success_after_failures", f"{ev.user} @ {ev.ip}", ev, ids + [eid], "critical", why,
                                 score=max(90, risk.score)))
        if travel:
            km, hours, pplace, peid = travel
            out.append(self._hit("impossible_travel", ev.user, ev, [peid, eid], "high",
                                 f"'{ev.user}' logged in from {pplace.city}, {pplace.country} and then {place.city}, "
                                 f"{place.country}, {km:,.0f} km apart, {hours * 60:.0f} minutes later "
                                 f"({km / hours:,.0f} km/h)", score=max(80, risk.score)))
        if risk.score >= c.risk_threshold and not risk.learning:
            out.append(self._hit("risky_login", ev.user, ev, [eid], "high" if risk.score >= 80 else "medium",
                                 f"risk {risk.score}/100: " + "; ".join(risk.reasons), score=risk.score))
        if ev.user == "root" and ev.method == "password":
            out.append(self._hit("root_password_login", f"root @ {ev.ip}", ev, [eid], "medium",
                                 f"root logged in with a password from {ev.ip} ({place.city}, {place.country})",
                                 score=max(50, risk.score)))
        self._last_success[ev.user] = (ev.ts, ev.ip, eid)
        return out

    # -- summaries -----------------------------------------------------------------------------
    def summary(self) -> dict:
        by_rule = Counter(i.rule for i in self.incidents)
        by_sev = Counter(i.severity for i in self.incidents)
        return {
            "events": len(self.events), "successes": self.counts[SUCCESS], "failures": self.counts[FAILURE],
            "invalid_user": self.counts[INVALID_USER], "incidents": len(self.incidents),
            "by_rule": dict(by_rule), "by_severity": dict(by_sev),
            "users": len({e.user for e in self.events}), "ips": len({e.ip for e in self.events}),
            "first": self.events[0].ts.isoformat() if self.events else None,
            "last": self.events[-1].ts.isoformat() if self.events else None,
        }
