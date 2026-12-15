"""IP -> place lookups from a plain CSV of networks.

The CSV has one network per row: network,country,city,lat,lon,asn,org
Any provider's data can be converted into it. Vigil ships with no real geolocation data; the demo
database covers only the documentation ranges (RFC 5737) used by the simulator.
"""
from __future__ import annotations

import bisect
import csv
import ipaddress
import math
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path


@dataclass(frozen=True, slots=True)
class Place:
    country: str
    city: str
    lat: float
    lon: float
    asn: int
    org: str


_LAN = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]
UNKNOWN = Place("??", "unknown", float("nan"), float("nan"), 0, "unknown")


class GeoDB:
    def __init__(self, rows: list[tuple[str, Place]] | None = None):
        self._v4: list[tuple[int, int, Place]] = []
        self._v6: list[tuple[int, int, Place]] = []
        for net, place in rows or []:
            self.add(net, place)
        self._finish()

    def add(self, network: str, place: Place) -> None:
        net = ipaddress.ip_network(network, strict=False)
        bucket = self._v4 if net.version == 4 else self._v6
        bucket.append((int(net.network_address), int(net.broadcast_address), place))

    def _finish(self) -> None:
        # Sort by start; for equal starts put the smallest network last so the most specific wins.
        for b in (self._v4, self._v6):
            b.sort(key=lambda r: (r[0], -(r[1] - r[0])))
        self._starts4 = [r[0] for r in self._v4]
        self._starts6 = [r[0] for r in self._v6]
        self.lookup.cache_clear()

    @classmethod
    def from_csv(cls, path: str | Path) -> GeoDB:
        db = cls()
        with open(path, newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                db.add(row["network"], Place(row["country"], row["city"], float(row["lat"]), float(row["lon"]),
                                             int(row.get("asn") or 0), row.get("org") or ""))
        db._finish()
        return db

    @lru_cache(maxsize=65536)  # noqa: B019 - one GeoDB per process, the cache is meant to live as long
    def lookup(self, ip: str) -> Place:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return UNKNOWN
        rows, starts = (self._v4, self._starts4) if addr.version == 4 else (self._v6, self._starts6)
        n = int(addr)
        i = bisect.bisect_right(starts, n) - 1
        # Networks may nest (a /16 with a /24 inside). Look at the few rows that start at or before n
        # and keep the smallest network that contains it.
        best = None
        for j in range(i, max(-1, i - 32), -1):
            start, end, place = rows[j]
            if start <= n <= end and (best is None or end - start < best[1] - best[0]):
                best = (start, end, place)
        if best:
            return best[2]
        if addr.is_loopback or addr.is_link_local or any(addr in n for n in _LAN if n.version == addr.version):
            return Place("LAN", "private network", float("nan"), float("nan"), 0, "private")
        return UNKNOWN


def km_between(a: Place, b: Place) -> float:
    """Great-circle distance in km (haversine). NaN if either place is unknown."""
    if math.isnan(a.lat) or math.isnan(b.lat):
        return float("nan")
    p1, p2 = math.radians(a.lat), math.radians(b.lat)
    dp, dl = p2 - p1, math.radians(b.lon - a.lon)
    h = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * 6371.0 * math.asin(math.sqrt(min(1.0, h)))
