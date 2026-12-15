from conftest import FAILURE, INVALID_USER, SUCCESS, ev, warm_up


def rules(engine):
    return sorted({i.rule for i in engine.incidents})


def test_brute_force_opens_one_incident_not_one_per_line(engine):
    for k in range(40):
        engine.feed(ev(k * 0.2, "root", "198.51.100.3"))
    bf = [i for i in engine.incidents if i.rule == "brute_force"]
    assert len(bf) == 1
    assert len(bf[0].event_ids) == 40 and bf[0].mitre == "T1110.001"
    assert "failed" in bf[0].reasons[-1]


def test_seven_failures_is_not_brute_force(engine):
    for k in range(7):
        engine.feed(ev(k, "asha", "198.51.100.3"))
    assert "brute_force" not in rules(engine)


def test_password_spray_needs_many_accounts_few_tries_each(engine):
    for k in range(14):
        engine.feed(ev(k, f"user{k}", "198.51.100.4"))
    assert "password_spray" in rules(engine)


def test_one_account_hammered_is_not_spray(engine):
    for k in range(60):
        engine.feed(ev(k * 0.1, "root", "198.51.100.4"))
    for k in range(10):
        engine.feed(ev(7 + k * 0.1, f"u{k}", "198.51.100.4"))
    assert "password_spray" not in rules(engine)


def test_distributed_brute_force(engine):
    for k in range(20):
        engine.feed(ev(k, "asha", f"198.51.100.{k % 6 + 1}"))
    assert "distributed_brute_force" in rules(engine)


def test_success_after_failures_from_attacker(engine):
    warm_up(engine)
    for k in range(9):
        engine.feed(ev(k, f"victim{k}", "198.51.100.5"))
    engine.feed(ev(10, "asha", "198.51.100.5", SUCCESS, "python-requests"))
    inc = [i for i in engine.incidents if i.rule == "success_after_failures"]
    assert inc and inc[0].severity == "critical"


def test_forgotten_password_on_usual_device_is_not_critical(engine):
    warm_up(engine)
    for k in range(6):
        engine.feed(ev(k * 0.5, "asha", "192.0.2.5", FAILURE, "Chrome / macOS"))
    engine.feed(ev(4, "asha", "192.0.2.5", SUCCESS, "Chrome / macOS"))
    assert "success_after_failures" not in rules(engine)
    assert engine.scored[-1].score >= 20  # still noted on the login's score


def test_impossible_travel(engine):
    warm_up(engine)
    engine.feed(ev(0, "asha", "192.0.2.5", SUCCESS, "Chrome / macOS"))
    engine.feed(ev(40, "asha", "198.51.100.6", SUCCESS, "Chrome / macOS"))
    inc = [i for i in engine.incidents if i.rule == "impossible_travel"]
    assert inc and "km/h" in inc[0].reasons[0]


def test_company_vpn_hop_is_not_travel(engine):
    warm_up(engine)
    engine.feed(ev(0, "asha", "192.0.2.5", SUCCESS, "Chrome / macOS"))
    engine.feed(ev(20, "asha", "203.0.113.20", SUCCESS, "Chrome / macOS"))  # VPN exit in Amsterdam
    assert "impossible_travel" not in rules(engine)


def test_risky_login_explains_its_score(engine):
    warm_up(engine)
    engine.feed(ev(12 * 60, "asha", "198.51.100.20", SUCCESS, "curl/8"))
    s = engine.scored[-1]
    assert s.score >= 60 and not s.learning
    text = " ".join(s.reasons)
    assert "first login from BR" in text and "new device: curl/8" in text and "unusual time" in text
    assert "risky_login" in rules(engine)


def test_new_users_are_learning_not_alerting(engine):
    engine.feed(ev(0, "newbie", "198.51.100.20", SUCCESS, "curl/8"))
    assert engine.scored[-1].learning and "risky_login" not in rules(engine)


def test_risky_logins_do_not_teach_the_baseline(engine):
    warm_up(engine)
    engine.feed(ev(12 * 60, "asha", "198.51.100.20", SUCCESS, "curl/8"))
    engine.feed(ev(12 * 60 + 5, "asha", "198.51.100.20", SUCCESS, "curl/8"))
    assert engine.scored[-1].score >= 60


def test_enumeration(engine):
    for k, name in enumerate(["oracle", "test", "pi", "ftp", "git", "nagios"]):
        engine.feed(ev(k, name, "198.51.100.7", INVALID_USER))
    assert "user_enumeration" in rules(engine)


def test_low_and_slow(engine):
    for k in range(25):
        engine.feed(ev(k * 45, "asha", "198.51.100.8"))
    assert "slow_brute_force" in rules(engine) and "brute_force" not in rules(engine)


def test_root_password_login(engine):
    engine.feed(ev(0, "root", "192.0.2.9", SUCCESS, method="password"))
    engine.feed(ev(5, "root", "192.0.2.9", SUCCESS, method="publickey"))
    assert [i.rule for i in engine.incidents] == ["root_password_login"]


def test_incidents_close_after_a_quiet_gap(engine):
    for burst in (0, 120):
        for k in range(10):
            engine.feed(ev(burst + k * 0.2, "root", "198.51.100.3"))
    assert len([i for i in engine.incidents if i.rule == "brute_force"]) == 2
