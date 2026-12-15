import json
import math

from vigil.cli import main
from vigil.evaluate import auc, run_seed
from vigil.geo import GeoDB, Place, km_between


def test_most_specific_network_wins():
    db = GeoDB([("10.0.0.0/8", Place("A", "a", 0, 0, 1, "big")), ("10.1.2.0/24", Place("B", "b", 0, 0, 2, "small"))])
    assert db.lookup("10.1.2.3").org == "small" and db.lookup("10.9.9.9").org == "big"
    assert db.lookup("192.168.1.1").country == "LAN" and db.lookup("8.8.8.8").country == "??"
    assert db.lookup("not an ip").country == "??"


def test_distance():
    mumbai, delhi = Place("IN", "", 19.076, 72.878, 0, ""), Place("IN", "", 28.614, 77.209, 0, "")
    assert 1130 < km_between(mumbai, delhi) < 1160
    assert math.isnan(km_between(mumbai, Place("?", "", float("nan"), float("nan"), 0, "")))


def test_auc():
    assert auc([3, 4], [1, 2]) == 1.0 and auc([1], [1]) == 0.5 and auc([1, 2], [3, 4]) == 0.0


def test_evaluation_on_a_small_simulation():
    r = run_seed(11, users=60, days=20)
    found = sum(d for d, _ in r.attacks.values())
    total = sum(t for _, t in r.attacks.values())
    assert total > 20 and found / total > 0.8
    assert r.false_incidents / r.logins < 0.01


def test_cli_simulate_scan_and_json(tmp_path, capsys):
    log, geo, out = tmp_path / "d.jsonl", tmp_path / "g.csv", tmp_path / "s.json"
    assert main(["simulate", "--seed", "3", "--users", "40", "--days", "14", "--out", str(log), "--geo-out", str(geo)]) == 0
    assert main(["scan", str(log), "--geo", str(geo), "--trust-asn", "64496", "--json", str(out)]) == 0
    text = capsys.readouterr().out
    assert "incidents" in text
    state = json.loads(out.read_text())
    assert state["summary"]["events"] > 1000 and state["incidents"] and state["timeline"]["buckets"]
    assert {"reasons", "mitre", "evidence"} <= set(state["incidents"][0])
