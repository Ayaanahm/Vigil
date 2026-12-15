import json
from datetime import timedelta, timezone

from vigil.events import FAILURE, INVALID_USER, SUCCESS
from vigil.parsers import JsonParser, SshParser, sniff, utc_offset

LINES = """\
Dec 10 06:55:46 LabSZ sshd[24200]: reverse mapping checking getaddrinfo for ns.marryaldkfaczcz.com [173.234.31.186] failed - POSSIBLE BREAK-IN ATTEMPT!
Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user webmaster from 173.234.31.186
Dec 10 06:55:46 LabSZ sshd[24200]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=173.234.31.186
Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2
Dec 10 07:07:38 LabSZ sshd[24206]: Failed password for root from 52.80.34.196 port 36060 ssh2
Dec 10 07:13:56 LabSZ sshd[24227]: message repeated 5 times: [ Failed password for root from 5.36.59.76 port 42393 ssh2]
Dec 10 07:13:56 LabSZ sshd[24227]: PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=5.36.59.76  user=root
Dec 10 09:32:20 LabSZ sshd[24680]: Accepted password for fztu from 119.137.62.142 port 49116 ssh2
Dec 10 09:40:01 LabSZ sshd[24690]: Accepted publickey for deploy from 2001:db8::7 port 50000 ssh2
"""


def test_ssh_lines_count_each_attempt_once():
    events = list(SshParser(2026).parse(LINES.splitlines()))
    outcomes = [e.outcome for e in events]
    assert outcomes.count(INVALID_USER) == 1
    assert outcomes.count(FAILURE) == 1 + 1 + 5   # invalid-user failure, root failure, 5 folded repeats
    assert outcomes.count(SUCCESS) == 2
    root = [e for e in events if e.ip == "5.36.59.76"]
    assert len(root) == 5 and all(e.user == "root" and e.valid_user for e in root)
    web = [e for e in events if e.user == "webmaster"]
    assert all(not e.valid_user for e in web)
    pk = events[-1]
    assert pk.method == "publickey" and pk.ip == "2001:db8::7" and pk.line == 9


def test_syslog_time_zone_and_year_rollover():
    p = SshParser(2025, tz=utc_offset("+05:30"))
    a = p.parse_line("Dec 31 23:59:00 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2")[0]
    b = p.parse_line("Jan  1 00:01:00 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2")[0]
    assert a.ts.tzinfo == timezone.utc and a.ts.hour == 18 and a.ts.minute == 29
    assert b.ts - a.ts == timedelta(minutes=2)  # without the rollover Jan 1 would land a year earlier


def test_iso_timestamps_and_sshd_session():
    p = SshParser(2026)
    e = p.parse_line("2026-03-01T10:00:00.5+01:00 web1 sshd-session[99]: Accepted publickey for ana from 192.0.2.9 port 22 ssh2")[0]
    assert e.ts.hour == 9 and e.host == "web1" and e.user == "ana"


def test_json_parser_maps_common_field_names():
    p = JsonParser()
    a = p.parse_line(json.dumps({"timestamp": "2026-01-02T03:04:05Z", "username": "ana", "client_ip": "192.0.2.4",
                                 "result": "SUCCESS", "userAgent": "Firefox"}))[0]
    assert a.outcome == SUCCESS and a.device == "Firefox" and a.ip == "192.0.2.4"
    b = p.parse_line(json.dumps({"time": 1767323045000, "user": {"name": "bo"}, "ip": "192.0.2.5", "outcome": "denied"}))[0]
    assert b.outcome == FAILURE and b.user == "bo" and b.ts.year == 2026
    assert p.parse_line("not json") == [] and p.parse_line('{"user": "x"}') == []


def test_sniff():
    assert sniff('{"a": 1}') == "json" and sniff("Dec 10 ...") == "ssh"
