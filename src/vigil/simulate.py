"""A labelled month of logins for a made-up 150-person company, with attacks injected.

Everything is synthetic. IP addresses come only from the documentation ranges (RFC 5737 and
RFC 3849) and AS numbers only from the documentation ranges (RFC 5398), so nothing here points at
a real network. The cities and their coordinates are real so travel speeds are realistic.

Normal behaviour includes the things that make detection hard: typo'd passwords, phones on mobile
networks, the company VPN, people flying between cities, and a few people who use a personal VPN
that exits in another country. Those last ones are a real source of false alarms and are left in.
"""
from __future__ import annotations

import ipaddress
import json
import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .events import FAILURE, INVALID_USER, SUCCESS, LoginEvent
from .geo import GeoDB, Place, km_between

# city: (country, lat, lon, utc offset hours)
CITIES = {
    "Mumbai": ("IN", 19.076, 72.878, 5.5), "Delhi": ("IN", 28.614, 77.209, 5.5),
    "Bengaluru": ("IN", 12.972, 77.595, 5.5), "Hyderabad": ("IN", 17.385, 78.487, 5.5),
    "Chennai": ("IN", 13.083, 80.271, 5.5), "Pune": ("IN", 18.520, 73.857, 5.5),
    "Kolkata": ("IN", 22.573, 88.364, 5.5), "Ahmedabad": ("IN", 23.023, 72.571, 5.5),
    "London": ("GB", 51.507, -0.128, 0), "Dubai": ("AE", 25.205, 55.271, 4),
    "Singapore": ("SG", 1.352, 103.820, 8), "Berlin": ("DE", 52.520, 13.405, 1),
    "Frankfurt": ("DE", 50.110, 8.682, 1), "Amsterdam": ("NL", 52.368, 4.904, 1),
    "Ashburn": ("US", 39.044, -77.487, -5), "Sao Paulo": ("BR", -23.551, -46.633, -3),
    "Lagos": ("NG", 6.524, 3.379, 1), "Moscow": ("RU", 55.756, 37.617, 3),
    "Hanoi": ("VN", 21.028, 105.854, 7), "Jakarta": ("ID", -6.208, 106.846, 7),
    "Bucharest": ("RO", 44.427, 26.103, 2), "Seoul": ("KR", 37.567, 126.978, 9),
}

# AS number: (organisation, kind). 64496-64511 and 65536-65551 are reserved for documentation.
NETWORKS = {
    64496: ("Example Corp VPN", "corp"), 64497: ("Example Fibre", "home"), 64498: ("Example Broadband", "home"),
    64499: ("Example Cable", "home"), 64500: ("Example Mobile", "mobile"), 64501: ("Example Wireless", "mobile"),
    64502: ("Example Office Network", "office"), 64503: ("Example Privacy VPN", "vpn"),
    64504: ("Example Cloud Hosting", "hosting"), 64505: ("Example VPS", "hosting"),
    64506: ("Example Bulletproof Hosting", "hosting"), 64507: ("Example Residential Proxy", "proxy"),
    64508: ("Example Airport Wi-Fi", "mobile"), 65536: ("Example Euro Telecom", "home"),
    65537: ("Example Gulf Telecom", "home"), 65538: ("Example Asia Telecom", "home"),
}

CORP_VPN = 64496
HOME_CITY_OF_REMOTE = {"London": 65536, "Dubai": 65537, "Singapore": 65538, "Berlin": 65536}

FIRST = ["aarav", "vivaan", "aditya", "vihaan", "arjun", "sai", "reyansh", "ayaan", "krishna", "ishaan", "ananya", "diya",
         "priya", "isha", "kavya", "meera", "riya", "sara", "nisha", "tara", "rohan", "kabir", "dev", "neel", "zara",
         "farah", "imran", "sana", "omar", "leela", "maya", "nikhil", "pooja", "rahul", "sneha", "varun", "yash", "aditi",
         "kiran", "manav"]
LAST = ["sharma", "verma", "iyer", "nair", "reddy", "khan", "patel", "shah", "gupta", "das", "rao", "menon", "joshi",
        "kapoor", "mehta", "pillai", "bose", "sinha", "qadri", "fernandes"]
DEVICES = ["Chrome 131 / Windows 11", "Chrome 131 / macOS 15", "Safari 18 / macOS 15", "Firefox 133 / Ubuntu 24.04",
           "Edge 131 / Windows 11", "Safari 18 / iPhone iOS 18", "Chrome 131 / Android 15", "Chrome 131 / ChromeOS"]
ATTACK_DEVICES = ["python-requests/2.32", "curl/8.11", "Go-http-client/2.0", "Chrome 96 / Windows 10",
                  "Firefox 115 / Windows 10", "okhttp/4.12"]
COMMON_NAMES = ["admin", "test", "guest", "info", "support", "oracle", "postgres", "ubuntu", "user", "backup", "ftp",
                "git", "jenkins", "hadoop", "deploy", "www", "mysql", "operator", "pi", "demo", "sales", "hr", "dev",
                "webmaster", "student", "service", "teamcity", "nagios", "kafka", "elastic", "minecraft", "steam"]


@dataclass
class Attack:
    id: str
    kind: str
    start: datetime
    description: str
    background: bool = False


class _Net:
    """Hands out documentation addresses: a /28 per (city, AS) from TEST-NET, then /48s from 2001:db8::/32."""

    def __init__(self):
        self._v4 = [b for r in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
                    for b in ipaddress.ip_network(r).subnets(new_prefix=28)]
        self._v6 = (ipaddress.ip_network(f"2001:db8:{i:x}::/48") for i in range(1, 65535))
        self.blocks: dict[tuple[str, int], ipaddress._BaseNetwork] = {}
        self.rows: list[tuple[str, Place]] = []

    def block(self, city: str, asn: int):
        key = (city, asn)
        if key not in self.blocks:
            net = self._v4.pop(0) if self._v4 and NETWORKS[asn][1] in ("hosting", "corp", "office", "vpn") else next(self._v6)
            self.blocks[key] = net
            cc, lat, lon, _ = CITIES[city]
            self.rows.append((str(net), Place(cc, city, lat, lon, asn, NETWORKS[asn][0])))
        return self.blocks[key]

    def ip(self, rng: random.Random, city: str, asn: int) -> str:
        net = self.block(city, asn)
        if net.version == 4:
            return str(net.network_address + rng.randrange(1, net.num_addresses - 1))
        return str(net.network_address + rng.randrange(1, 2**16))


@dataclass
class User:
    name: str
    city: str
    home_asn: int
    mobile_asn: int
    devices: list[str]
    start_hour: float
    hours: float
    rate: float
    vpn_user: bool
    privacy_vpn_exit: str | None
    home_ip: str = ""
    office_ip: str = ""


class Simulation:
    def __init__(self, seed: int = 1, users: int = 150, days: int = 30,
                 start: datetime = datetime(2026, 11, 2, tzinfo=timezone.utc)):
        self.rng = random.Random(seed)
        self.seed, self.days, self.start = seed, days, start
        self.net = _Net()
        self.rows: list[tuple[datetime, dict, str | None]] = []
        self.attacks: list[Attack] = []
        self.users = self._make_users(users)
        self.scanner_ips: list[str] = []

    # -- people ----------------------------------------------------------------------------------
    def _make_users(self, n: int) -> list[User]:
        rng, out, names = self.rng, [], set()
        indian = [c for c, v in CITIES.items() if v[0] == "IN"]
        while len(out) < n:
            name = f"{rng.choice(FIRST)}.{rng.choice(LAST)}"
            if name in names:
                if len(names) < len(FIRST) * len(LAST) // 2:
                    continue
                name += str(sum(1 for x in names if x.startswith(name)) + 1)  # big companies have two Priya Shahs
            names.add(name)
            remote = rng.random() < 0.06
            city = rng.choice(list(HOME_CITY_OF_REMOTE)) if remote else rng.choice(indian)
            home_asn = HOME_CITY_OF_REMOTE[city] if remote else rng.choice([64497, 64498, 64499])
            u = User(name, city, home_asn, rng.choice([64500, 64501]),
                     rng.sample(DEVICES[:5], 1) + rng.sample(DEVICES[5:], 1) if rng.random() < 0.7 else rng.sample(DEVICES, 1),
                     rng.uniform(8, 10.5), rng.uniform(8, 10), rng.uniform(1.2, 3.5), rng.random() < 0.35,
                     rng.choice(["Amsterdam", "Frankfurt", "Singapore", "London"]) if rng.random() < 0.06 else None)
            u.home_ip = self.net.ip(rng, city, home_asn)
            u.office_ip = self.net.ip(rng, city, 64502 if not remote else home_asn)
            out.append(u)
        return out

    def _emit(self, ts: datetime, user: str, ip: str, outcome: str, device: str, label: str | None,
              method: str = "password") -> None:
        rec = {"ts": ts.isoformat().replace("+00:00", "Z"), "user": user, "ip": ip,
               "outcome": "success" if outcome == SUCCESS else ("invalid_user" if outcome == INVALID_USER else "failure"),
               "method": method, "device": device, "app": "portal"}
        self.rows.append((ts, rec, label))

    def _normal(self) -> None:
        rng = self.rng
        trips = self.trips = {u.name: None for u in self.users}
        # a few people travel: (user, day, destination)
        for u in rng.sample(self.users, max(3, len(self.users) // 20)):
            day = rng.randrange(3, self.days - 3)
            dest = rng.choice([c for c in CITIES if c != u.city and c in ("Delhi", "Bengaluru", "Mumbai", "Singapore", "Dubai", "London")])
            trips[u.name] = (day, rng.randrange(2, 5), dest)
        for u in self.users:
            last_place, last_ts = u.city, self.start
            for d in range(self.days):
                day0 = self.start + timedelta(days=d)
                weekday = day0.weekday() < 5
                n = _poisson(rng, u.rate if weekday else u.rate * 0.12)
                city = u.city
                trip = trips[u.name]
                if trip and trip[0] <= d < trip[0] + trip[1]:
                    city = trip[2]
                times = sorted(rng.uniform(u.start_hour, u.start_hour + u.hours) if rng.random() < 0.93 else rng.uniform(19, 23.5)
                               for _ in range(n))
                for local_h in times:
                    ts = day0 + timedelta(hours=local_h - CITIES[city][3])
                    if last_place != city:  # first login after a flight: at least the flight time later
                        ts = max(ts, last_ts + timedelta(hours=km_between(self._place(last_place), self._place(city)) / 750 + 1))
                    r = rng.random()
                    if city != u.city:
                        asn = 64508 if rng.random() < 0.3 else (64500 if CITIES[city][0] == "IN" else
                                                                 {"Singapore": 65538, "Dubai": 65537, "London": 65536}.get(city, 64500))
                        ip = self.net.ip(rng, city, asn)
                    elif u.vpn_user and r < 0.35:
                        ip = self.net.ip(rng, "Mumbai", CORP_VPN)
                    elif u.privacy_vpn_exit and r < 0.45:
                        ip = self.net.ip(rng, u.privacy_vpn_exit, 64503)
                    elif r < 0.65 and weekday:
                        ip = u.office_ip
                    elif r < 0.85:
                        ip = u.home_ip
                    else:
                        ip = self.net.ip(rng, u.city, u.mobile_asn)
                    last_place, last_ts = city, ts
                    device = rng.choice(u.devices)
                    if rng.random() < 0.06:  # typo'd password, sometimes twice
                        for k in range(1 + (rng.random() < 0.3)):
                            self._emit(ts - timedelta(seconds=rng.uniform(5, 40) * (k + 1)), u.name, ip, FAILURE, device, None)
                    if rng.random() < 0.004:  # a locked-out morning: several wrong passwords, then the right one
                        for k in range(rng.randrange(4, 7)):
                            self._emit(ts - timedelta(seconds=30 * (k + 1)), u.name, ip, FAILURE, device, None)
                    self._emit(ts, u.name, ip, SUCCESS, device, None, "sso" if rng.random() < 0.2 else "password")
        # Internet background: scanners that try a couple of common names and leave. Malicious, but
        # so small and constant that a useful tool shouldn't page anyone for them.
        for k in range(self.days * 6):
            ts = self.start + timedelta(seconds=rng.uniform(0, self.days * 86400))
            city = rng.choice(["Ashburn", "Frankfurt", "Amsterdam", "Sao Paulo", "Hanoi", "Moscow", "Seoul", "Jakarta"])
            ip = self.net.ip(rng, city, rng.choice([64504, 64505, 64506]))
            aid = f"scan-{k}"
            self.attacks.append(Attack(aid, "background_scan", ts, f"{ip} tried a couple of common names", True))
            for j in range(rng.randrange(1, 4)):
                self._emit(ts + timedelta(seconds=j * rng.uniform(1, 6)), rng.choice(COMMON_NAMES[:8]), ip, INVALID_USER,
                           rng.choice(ATTACK_DEVICES), aid)

    def _place(self, city: str) -> Place:
        cc, lat, lon, _ = CITIES[city]
        return Place(cc, city, lat, lon, 0, "")

    # -- attacks ---------------------------------------------------------------------------------
    def _attack_time(self) -> datetime:
        return self.start + timedelta(days=self.rng.uniform(8, self.days - 1), hours=self.rng.uniform(-12, 0))

    def _bad_ip(self, cities=("Ashburn", "Frankfurt", "Amsterdam", "Sao Paulo", "Lagos", "Moscow", "Hanoi", "Jakarta",
                              "Bucharest", "Seoul")) -> str:
        return self.net.ip(self.rng, self.rng.choice(cities), self.rng.choice([64504, 64505, 64506, 64507]))

    def _attacks(self) -> None:
        rng, n = self.rng, 0

        def new(kind: str, start: datetime, desc: str) -> str:
            nonlocal n
            n += 1
            aid = f"{kind}-{n}"
            self.attacks.append(Attack(aid, kind, start, desc))
            return aid

        names = [u.name for u in self.users]
        for _ in range(4):  # brute force
            t, ip = self._attack_time(), self._bad_ip()
            target = rng.choice(names + ["admin", "root"])
            tries = rng.randrange(30, 200)
            aid = new("brute_force", t, f"{ip} guesses {tries} passwords for {target}")
            dev = rng.choice(ATTACK_DEVICES)
            for _k in range(tries):
                t += timedelta(seconds=rng.uniform(2, 20))
                self._emit(t, target, ip, FAILURE if target in names else INVALID_USER, dev, aid)
        for _ in range(3):  # password spray
            t, ip = self._attack_time(), self._bad_ip()
            victims = rng.sample(names, min(len(names), rng.randrange(25, 60)))
            aid = new("password_spray", t, f"{ip} tries one or two common passwords on {len(victims)} accounts")
            dev = rng.choice(ATTACK_DEVICES)
            for v in victims:
                for _k in range(rng.choice([1, 1, 2])):
                    t += timedelta(seconds=rng.uniform(5, 40))
                    self._emit(t, v, ip, FAILURE, dev, aid)
        for _ in range(2):  # distributed brute force (a botnet on one account)
            t = self._attack_time()
            target = rng.choice(names)
            ips = [self._bad_ip() for _ in range(rng.randrange(8, 20))]
            tries = rng.randrange(40, 100)
            aid = new("distributed_brute_force", t, f"{len(ips)} IPs share {tries} guesses at {target}")
            for _k in range(tries):
                t += timedelta(seconds=rng.uniform(10, 30))
                self._emit(t, target, rng.choice(ips), FAILURE, rng.choice(ATTACK_DEVICES), aid)
        for _ in range(3):  # credential stuffing that works once
            t, ip = self._attack_time(), self._bad_ip()
            listed = rng.sample(names, min(len(names), rng.randrange(12, 25))) + rng.sample(COMMON_NAMES, 5)
            rng.shuffle(listed)
            winner = next(x for x in listed if x in names)
            aid = new("credential_stuffing", t, f"{ip} replays {len(listed)} leaked logins; {winner}'s works")
            dev = rng.choice(ATTACK_DEVICES)
            for x in listed:
                if x == winner:
                    continue
                t += timedelta(seconds=rng.uniform(3, 25))
                self._emit(t, x, ip, FAILURE if x in names else INVALID_USER, dev, aid)
            self._emit(t + timedelta(seconds=rng.uniform(3, 25)), winner, ip, SUCCESS, dev, aid)
        for _ in range(3):  # stolen password used abroad right after the owner logged in
            victim = rng.choice([u for u in self.users if not self.trips[u.name] and not u.privacy_vpn_exit])
            t = self._attack_time().replace(hour=int(9 - CITIES[victim.city][3]) % 24, minute=rng.randrange(60))
            self._emit(t, victim.name, victim.office_ip, SUCCESS, victim.devices[0], None)
            ip = self._bad_ip(("Lagos", "Moscow", "Sao Paulo", "Ashburn", "Bucharest"))
            t2 = t + timedelta(minutes=rng.uniform(10, 90))
            aid = new("impossible_travel", t2, f"{victim.name}'s password used from abroad minutes after their own login")
            self._emit(t2, victim.name, ip, SUCCESS, rng.choice(ATTACK_DEVICES + victim.devices), aid)
        for _ in range(3):  # quiet takeover: a single clean login, nothing else
            victim = rng.choice(self.users)
            t = self._attack_time()
            ip = self._bad_ip(("Lagos", "Moscow", "Hanoi", "Jakarta", "Bucharest", "Seoul", "Sao Paulo"))
            local = (t + timedelta(hours=CITIES[victim.city][3])).hour
            aid = new("quiet_takeover", t, f"one login to {victim.name} from a new country at {local:02d}:00 local time")
            self._emit(t, victim.name, ip, SUCCESS, rng.choice(ATTACK_DEVICES), aid)
        for _ in range(3):  # look-alike takeover: residential proxy in the victim's city, a normal browser, work hours
            victim = rng.choice(self.users)
            day = self.start + timedelta(days=rng.randrange(9, self.days - 1))
            t = day + timedelta(hours=rng.uniform(victim.start_hour, victim.start_hour + 6) - CITIES[victim.city][3])
            ip = self.net.ip(rng, victim.city, 64507)
            aid = new("lookalike_takeover", t, f"{victim.name}'s password used from a home connection in their own city")
            self._emit(t, victim.name, ip, SUCCESS, rng.choice([d for d in DEVICES if d not in victim.devices]), aid)
        for _ in range(3):  # username enumeration
            t, ip = self._attack_time(), self._bad_ip()
            probe = rng.sample(COMMON_NAMES, rng.randrange(10, 30))
            aid = new("user_enumeration", t, f"{ip} checks which of {len(probe)} account names exist")
            for x in probe:
                t += timedelta(seconds=rng.uniform(1, 10))
                self._emit(t, x, ip, INVALID_USER, "curl/8.11", aid)
        for _ in range(2):  # low and slow
            t, ip = self._attack_time() - timedelta(days=1), self._bad_ip()
            target = rng.choice(names)
            tries = rng.randrange(30, 60)
            aid = new("slow_brute_force", t, f"{ip} guesses {target}'s password every 20-60 minutes, {tries} times")
            dev = rng.choice(ATTACK_DEVICES)
            for _k in range(tries):
                t += timedelta(minutes=rng.uniform(20, 60))
                self._emit(t, target, ip, FAILURE, dev, aid)

    # -- output ----------------------------------------------------------------------------------
    def build(self) -> tuple[list[LoginEvent], list[str | None], GeoDB]:
        self._normal()
        self._attacks()
        self.rows.sort(key=lambda r: r[0])
        events, labels = [], []
        for n, (ts, rec, label) in enumerate(self.rows, 1):
            raw = json.dumps(rec)
            outcome = rec["outcome"]
            events.append(LoginEvent(ts, rec["user"], rec["ip"], outcome, "portal", rec["method"],
                                     outcome != INVALID_USER, rec["device"], "portal", n, raw))
            labels.append(label)
        return events, labels, GeoDB(self.net.rows)

    def write(self, log_path: str, geo_path: str, labels_path: str | None = None) -> None:
        events, labels, _ = self.build()
        with open(log_path, "w") as fh:
            for e in events:
                fh.write(e.raw + "\n")
        with open(geo_path, "w") as fh:
            fh.write("network,country,city,lat,lon,asn,org\n")
            for net, p in self.net.rows:
                fh.write(f"{net},{p.country},{p.city},{p.lat},{p.lon},{p.asn},{p.org}\n")
        if labels_path:
            with open(labels_path, "w") as fh:
                for e, lab in zip(events, labels, strict=True):
                    fh.write(json.dumps({"line": e.line, "attack": lab}) + "\n")
                fh.write(json.dumps({"attacks": [a.__dict__ | {"start": a.start.isoformat()} for a in self.attacks]}) + "\n")


def _poisson(rng: random.Random, lam: float) -> int:
    # Knuth's method; lam is small here
    import math
    limit, k, p = math.exp(-lam), 0, 1.0
    while True:
        p *= rng.random()
        if p <= limit:
            return k
        k += 1
