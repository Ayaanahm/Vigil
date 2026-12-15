"""Parsers for OpenSSH syslog lines and JSON-lines auth logs.

sshd writes several lines for one attempt (a "Failed password" line, pam_unix lines, a PAM summary).
Only the sshd lines that stand for exactly one attempt are counted, so nothing is double counted:

  Accepted <method> for <user> from <ip> port <n>            -> success
  Failed <method> for [invalid user ]<user> from <ip> ...     -> failure
  message repeated <n> times: [ Failed ... ]                  -> n failures (syslog compression)
  Invalid user <user> from <ip>                               -> invalid_user (name probing, not a password try)

pam_unix "authentication failure" and "PAM n more authentication failures" lines repeat what the
"Failed" lines already say, so they are skipped.
"""
from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from datetime import datetime, timedelta, timezone, tzinfo

from .events import FAILURE, INVALID_USER, SUCCESS, LoginEvent

MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

# "Dec 10 06:55:46 LabSZ sshd[24200]: msg"  or  "2026-12-10T06:55:46.123+05:30 host sshd[1]: msg"
_BSD = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+sshd(?:-session)?\[\d+\]:\s+(?P<msg>.*)$")
_ISO = re.compile(r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<host>\S+)\s+sshd(?:-session)?\[\d+\]:\s+(?P<msg>.*)$")

_ACCEPTED = re.compile(r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[0-9A-Fa-f:.]+) port \d+")
_FAILED = re.compile(r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>.*?) from (?P<ip>[0-9A-Fa-f:.]+) port \d+")
_REPEATED = re.compile(r"^message repeated (?P<n>\d+) times: \[\s*(?P<inner>.*?)\]?\s*$")
_INVALID = re.compile(r"^Invalid user (?P<user>.*?) from (?P<ip>[0-9A-Fa-f:.]+)(?: port \d+)?\s*$")


_FRACTION = re.compile(r"\.(\d+)")


def _iso(text: str) -> datetime:
    """datetime.fromisoformat before Python 3.11 wants 'Z' spelled out and exactly 3 or 6 fraction digits."""
    text = text.strip().replace("Z", "+00:00")
    text = _FRACTION.sub(lambda m: "." + (m[1] + "000000")[:6], text, count=1)
    if re.search(r"[+-]\d{4}$", text):
        text = text[:-2] + ":" + text[-2:]
    return datetime.fromisoformat(text)


def _name(user: str) -> str:
    user = user.strip()
    return user if user else "(empty)"


class SshParser:
    """Turns sshd syslog lines into LoginEvents.

    Classic syslog timestamps have no year and no zone, so the caller gives both. When the month goes
    backwards (a log that runs from December into January) the year is moved forward by one.
    """

    def __init__(self, year: int | None = None, tz: tzinfo = timezone.utc):
        self.year = year or datetime.now(timezone.utc).year
        self.tz = tz
        self._last_month = 0
        self.lines = 0
        self.matched = 0

    def _bsd_time(self, mon: str, day: str, hms: str) -> datetime:
        month = MONTHS[mon]
        if self._last_month and month < self._last_month - 6:
            self.year += 1
        self._last_month = month
        h, m, s = (int(x) for x in hms.split(":"))
        return datetime(self.year, month, int(day), h, m, s, tzinfo=self.tz).astimezone(timezone.utc)

    def parse_line(self, line: str, lineno: int = 0) -> list[LoginEvent]:
        self.lines += 1
        line = line.rstrip("\n")
        m = _BSD.match(line)
        if m:
            ts = self._bsd_time(m["mon"], m["day"], m["time"])
        else:
            m = _ISO.match(line)
            if not m:
                return []
            ts = _iso(m["iso"])
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=self.tz)
            ts = ts.astimezone(timezone.utc)
        events = self._parse_msg(m["msg"], ts, m["host"], lineno, line)
        if events:
            self.matched += 1
        return events

    def _parse_msg(self, msg: str, ts: datetime, host: str, lineno: int, raw: str) -> list[LoginEvent]:
        r = _REPEATED.match(msg)
        if r:
            inner = self._parse_msg(r["inner"], ts, host, lineno, raw)
            return inner * int(r["n"]) if inner else []
        a = _ACCEPTED.match(msg)
        if a:
            return [LoginEvent(ts, a["user"], a["ip"], SUCCESS, "ssh", a["method"], True, "", host, lineno, raw)]
        f = _FAILED.match(msg)
        if f:
            valid = not f["invalid"]
            return [LoginEvent(ts, _name(f["user"]), f["ip"], FAILURE, "ssh", f["method"], valid, "", host, lineno, raw)]
        i = _INVALID.match(msg)
        if i:
            return [LoginEvent(ts, _name(i["user"]), i["ip"], INVALID_USER, "ssh", "", False, "", host, lineno, raw)]
        return []

    def parse(self, lines: Iterable[str]) -> Iterator[LoginEvent]:
        for n, line in enumerate(lines, 1):
            yield from self.parse_line(line, n)


# JSON field names seen in common identity-provider and app logs, tried in order.
_JSON_KEYS = {
    "ts": ("ts", "timestamp", "time", "@timestamp", "published", "eventTime"),
    "user": ("user", "username", "user_name", "actor", "userPrincipalName", "email"),
    "ip": ("ip", "src_ip", "source_ip", "client_ip", "ipAddress", "sourceIPAddress"),
    "outcome": ("outcome", "result", "status", "success"),
    "device": ("device", "user_agent", "userAgent", "ua"),
    "method": ("method", "auth_method", "factor"),
    "app": ("app", "application", "service", "source"),
}
_SUCCESS_WORDS = {"success", "succeeded", "ok", "allow", "allowed", "true", "pass", "passed", "1"}


def _pick(obj: dict, names: tuple[str, ...]):
    for n in names:
        if n in obj and obj[n] not in (None, ""):
            return obj[n]
    return None


class JsonParser:
    """One JSON object per line. Needs at least a time, a user, an IP and an outcome."""

    def __init__(self, tz: tzinfo = timezone.utc):
        self.tz = tz
        self.lines = 0
        self.matched = 0

    def parse_line(self, line: str, lineno: int = 0) -> list[LoginEvent]:
        self.lines += 1
        line = line.strip()
        if not line.startswith("{"):
            return []
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            return []
        if isinstance(obj.get("user"), dict):  # e.g. {"user": {"name": ...}}
            obj["user"] = obj["user"].get("name") or obj["user"].get("id")
        ts, user, ip, outcome = (_pick(obj, _JSON_KEYS[k]) for k in ("ts", "user", "ip", "outcome"))
        if ts is None or user is None or ip is None or outcome is None:
            return []
        if isinstance(ts, (int, float)):
            when = datetime.fromtimestamp(ts / 1000 if ts > 1e11 else ts, timezone.utc)
        else:
            when = _iso(str(ts))
            if when.tzinfo is None:
                when = when.replace(tzinfo=self.tz)
            when = when.astimezone(timezone.utc)
        word = str(outcome).strip().lower()
        if word in ("invalid_user", "unknown_user", "no_such_user"):
            result, valid = INVALID_USER, False
        else:
            result, valid = (SUCCESS if word in _SUCCESS_WORDS else FAILURE), True
        self.matched += 1
        return [LoginEvent(when, str(user), str(ip), result, str(_pick(obj, _JSON_KEYS["app"]) or "app"),
                           str(_pick(obj, _JSON_KEYS["method"]) or ""), valid, str(_pick(obj, _JSON_KEYS["device"]) or ""),
                           "", lineno, line)]

    def parse(self, lines: Iterable[str]) -> Iterator[LoginEvent]:
        for n, line in enumerate(lines, 1):
            yield from self.parse_line(line, n)


def sniff(first_line: str) -> str:
    return "json" if first_line.lstrip().startswith("{") else "ssh"


def parse_file(path: str, fmt: str = "auto", year: int | None = None, tz: tzinfo = timezone.utc) -> list[LoginEvent]:
    with open(path, encoding="utf-8", errors="replace") as fh:
        lines = fh.readlines()
    if fmt == "auto":
        fmt = sniff(next((ln for ln in lines if ln.strip()), ""))
    parser = JsonParser(tz) if fmt == "json" else SshParser(year, tz)
    return list(parser.parse(lines))


def utc_offset(text: str) -> tzinfo:
    """'+05:30' or 'UTC' -> tzinfo."""
    if text.upper() in ("UTC", "Z", ""):
        return timezone.utc
    sign = -1 if text.startswith("-") else 1
    hh, _, mm = text.lstrip("+-").partition(":")
    return timezone(sign * timedelta(hours=int(hh), minutes=int(mm or 0)))
