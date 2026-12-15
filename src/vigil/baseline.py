"""Per-user baselines and the explained 0-100 risk score for every successful login.

Each signal adds a fixed number of points and a sentence saying why. The weights are deliberately
simple so a person reading an alert can check the arithmetic.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .events import LoginEvent
from .geo import GeoDB, Place

if TYPE_CHECKING:
    from .detect import Config

LEARNING_LOGINS = 8
PROMOTE_AFTER_DAYS = 3

WEIGHTS = {
    "new_country": 35,
    "rare_country": 10,
    "new_network": 15,
    "new_device": 15,
    "unusual_hour": 20,
    "after_failures": 20,
    "privileged_password": 10,
    "impossible_travel": 40,
}


@dataclass
class Profile:
    logins: int = 0
    countries: Counter = field(default_factory=Counter)
    asns: Counter = field(default_factory=Counter)
    places: Counter = field(default_factory=Counter)   # (country, AS) pairs this user logs in from
    pending: dict = field(default_factory=dict)        # (country, AS) -> days it appeared in a flagged login
    devices: Counter = field(default_factory=Counter)
    hours: list[int] = field(default_factory=lambda: [0] * 24)


@dataclass
class RiskResult:
    score: int
    reasons: list[str]
    learning: bool


class Profiles:
    def __init__(self, cfg: Config, geo: GeoDB):
        self.cfg = cfg
        self.geo = geo
        self.by_user: dict[str, Profile] = {}

    def hour_probability(self, p: Profile, hour: int) -> float:
        """How usual this hour is for the user, smoothed over neighbouring hours."""
        h = p.hours
        near = h[hour] + 0.5 * (h[(hour - 1) % 24] + h[(hour + 1) % 24])
        return (near + 0.5) / (2 * p.logins + 12)

    def familiar(self, ev: LoginEvent, place: Place) -> bool:
        """True when this user has logged in normally from this network and device before."""
        p = self.by_user.get(ev.user)
        if not p:
            return False
        known_device = not ev.device or p.devices[ev.device] > 0
        known_network = bool(place.asn) and p.asns[place.asn] > 0
        # their usual device on a network they haven't used (a phone on new Wi-Fi) in their usual country
        return known_device and (known_network or p.countries[place.country] > 0)

    def usual_place(self, user: str, place: Place, min_logins: int = 2) -> bool:
        """True when the user has logged in normally from this country and network a few times."""
        p = self.by_user.get(user)
        return bool(p and place.asn and p.places[(place.country, place.asn)] >= min_logins)

    def known_place(self, user: str, place: Place) -> bool:
        """True when the user has been seen at this country and network before, flagged or not."""
        p = self.by_user.get(user)
        key = (place.country, place.asn)
        return bool(p and place.asn and (p.places[key] > 0 or key in p.pending))

    def score(self, ev: LoginEvent, place: Place, recent_failures: int, impossible_travel: bool) -> RiskResult:
        p = self.by_user.setdefault(ev.user, Profile())
        learning = p.logins < LEARNING_LOGINS
        trusted = place.asn in self.cfg.trusted_asns
        pts, why = 0, []

        if not learning and not trusted:
            if place.country != "??" and p.countries[place.country] == 0:
                pts += WEIGHTS["new_country"]
                why.append(f"first login from {place.country} (usual: {', '.join(c for c, _ in p.countries.most_common(2))})")
            elif place.country != "??" and p.countries[place.country] / p.logins < 0.05:
                pts += WEIGHTS["rare_country"]
                why.append(f"{place.country} is rare for this user ({p.countries[place.country]} of {p.logins} logins)")
            if place.asn and p.asns[place.asn] == 0:
                pts += WEIGHTS["new_network"]
                why.append(f"new network: {place.org} (AS{place.asn})")
        if not learning and ev.device and p.devices[ev.device] == 0:
            pts += WEIGHTS["new_device"]
            why.append(f"new device: {ev.device}")
        if not learning:
            hour = ev.ts.hour
            prob = self.hour_probability(p, hour)
            if prob < 0.03:
                pts += WEIGHTS["unusual_hour"]
                why.append(f"unusual time: {hour:02d}:00 UTC (about {prob:.0%} of this user's logins)")
        if recent_failures >= 3:
            pts += WEIGHTS["after_failures"]
            why.append(f"{recent_failures} failed logins for the account in the last 30 minutes")
        if ev.user in self.cfg.privileged_users and ev.method == "password":
            pts += WEIGHTS["privileged_password"]
            why.append(f"privileged account '{ev.user}' used a password, not a key")
        if impossible_travel:
            pts += WEIGHTS["impossible_travel"]
            why.append("too far from the last login to have travelled there")

        score = min(100, pts)
        # Only learn from logins that look normal, so an attacker can't teach the baseline their habits
        # in one go. A new place that keeps appearing on different days (a new VPN, a move) is accepted
        # on its third day. That is a trade-off: an attacker who stays quiet for three days gets
        # learned too, but the first two logins have already been flagged by then.
        learn = score < self.cfg.risk_threshold
        if not learn and place.asn and not recent_failures:
            days = p.pending.setdefault((place.country, place.asn), set())
            days.add(ev.ts.date())
            if len(days) >= PROMOTE_AFTER_DAYS:
                learn = True
                p.places[(place.country, place.asn)] += 1
                del p.pending[(place.country, place.asn)]
                why.append(f"{place.org} in {place.country} seen on {PROMOTE_AFTER_DAYS} different days; "
                           "treating it as usual for this user from now on")
        if learn:
            p.logins += 1
            p.countries[place.country] += 1
            if place.asn:
                p.asns[place.asn] += 1
                p.places[(place.country, place.asn)] += 1
            if ev.device:
                p.devices[ev.device] += 1
            p.hours[ev.ts.hour] += 1
        return RiskResult(score, why, learning)
