"""Measure detection on the labelled simulation: per-attack detection, false alarms, timing and score AUC."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass

from .detect import Config, Engine
from .simulate import CORP_VPN, Simulation

KINDS = ["brute_force", "password_spray", "distributed_brute_force", "credential_stuffing", "impossible_travel",
         "quiet_takeover", "lookalike_takeover", "user_enumeration", "slow_brute_force"]


def demo_config() -> Config:
    return Config(trusted_asns=frozenset({CORP_VPN}))


def auc(pos: list[float], neg: list[float]) -> float:
    """Probability a random attack login scores above a random normal one (ties count half)."""
    if not pos or not neg:
        return float("nan")
    ranked = sorted([(s, 1) for s in pos] + [(s, 0) for s in neg])
    rank_sum, i = 0.0, 0
    while i < len(ranked):
        j = i
        while j < len(ranked) and ranked[j][0] == ranked[i][0]:
            j += 1
        avg = (i + j + 1) / 2
        rank_sum += avg * sum(1 for k in range(i, j) if ranked[k][1])
        i = j
    return (rank_sum - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg))


@dataclass
class SeedResult:
    seed: int
    events: int
    logins: int
    attacks: dict[str, tuple[int, int]]        # kind -> (detected, total)
    minutes_to_detect: dict[str, list[float]]
    incidents: int
    true_incidents: int
    background_incidents: int
    false_incidents: int
    false_by_rule: Counter
    auc: float
    false_examples: list[str]
    false_vpn: int = 0
    lookalike_scores: list[int] | None = None
    normal_scores: list[int] | None = None


def run_seed(seed: int, users: int = 150, days: int = 30) -> SeedResult:
    sim = Simulation(seed, users=users, days=days)
    events, labels, geo = sim.build()
    eng = Engine(demo_config(), geo).run(events)
    by_id = {a.id: a for a in sim.attacks}

    detected_at: dict[str, float] = {}
    true_inc = bg_inc = false_inc = 0
    false_by_rule: Counter = Counter()
    false_examples: list[str] = []
    false_vpn = 0
    for inc in eng.incidents:
        hit = {labels[i] for i in inc.event_ids if labels[i]}
        real = {a for a in hit if not by_id[a].background}
        if real:
            true_inc += 1
            for a in real:
                mins = (inc.detected_at - by_id[a].start).total_seconds() / 60
                detected_at[a] = min(detected_at.get(a, mins), mins)
        elif hit:
            bg_inc += 1
        else:
            false_inc += 1
            false_by_rule[inc.rule] += 1
            if any(geo.lookup(events[i].ip).org == "Example Privacy VPN" for i in inc.event_ids):
                false_vpn += 1
            if len(false_examples) < 6:
                false_examples.append(f"{inc.rule}: {inc.reasons[0]}")

    attacks, minutes = {}, defaultdict(list)
    for kind in KINDS:
        ids = [a.id for a in sim.attacks if a.kind == kind]
        found = [a for a in ids if a in detected_at]
        attacks[kind] = (len(found), len(ids))
        minutes[kind] = [max(0.0, detected_at[a]) for a in found]

    pos = [s.score for s in eng.scored if labels[s.event_id] and not by_id[labels[s.event_id]].background]
    neg = [s.score for s in eng.scored if not labels[s.event_id]]
    return SeedResult(seed, len(events), eng.counts["success"], attacks, dict(minutes), len(eng.incidents), true_inc,
                      bg_inc, false_inc, false_by_rule, auc(pos, neg), false_examples, false_vpn,
                      [s.score for s in eng.scored if (labels[s.event_id] or "").startswith("lookalike")], neg)


def run(seeds: list[int], users: int = 150, days: int = 30) -> list[SeedResult]:
    return [run_seed(s, users, days) for s in seeds]


def lookalike_note(results: list[SeedResult]) -> str:
    look = sorted(x for r in results for x in (r.lookalike_scores or []))
    normal = [x for r in results for x in (r.normal_scores or [])]
    if not look:
        return ""
    cut = look[len(look) // 2]
    above = sum(1 for x in normal if x >= cut)
    days = len(results) * 30
    return (f"Those logins still score {cut} (median), above {1 - above / len(normal):.1%} of normal logins. A daily review "
            f"list of every login scoring {cut} or more would have held {above / days:.1f} normal logins a day "
            f"and caught {sum(1 for x in look if x >= cut)} of {len(look)} look-alike takeovers: cheap enough for a "
            "person to skim, but it is a review queue, not an alert.")


def report(results: list[SeedResult]) -> str:
    seeds = ", ".join(str(r.seed) for r in results)
    total_events = sum(r.events for r in results)
    total_logins = sum(r.logins for r in results)
    lines = [f"# Vigil evaluation on synthetic data (seeds {seeds})", "",
             f"{len(results)} simulated months of a 150-person company: {total_events:,} auth events, "
             f"{total_logins:,} successful logins, {sum(sum(t for _, t in r.attacks.values()) for r in results)} labelled attacks.",
             "The thresholds were tuned on seed 1 only; these seeds were not looked at while tuning.", "",
             "| Attack | Detected | Median minutes to detect |", "|---|---|---|"]
    det_all = tot_all = 0
    for kind in KINDS:
        d = sum(r.attacks[kind][0] for r in results)
        t = sum(r.attacks[kind][1] for r in results)
        det_all, tot_all = det_all + d, tot_all + t
        mins = sorted(m for r in results for m in r.minutes_to_detect.get(kind, []))
        med = f"{mins[len(mins) // 2]:.1f}" if mins else "-"
        lines.append(f"| {kind.replace('_', ' ')} | {d}/{t} | {med} |")
    inc = sum(r.incidents for r in results)
    true_inc = sum(r.true_incidents for r in results)
    bg = sum(r.background_incidents for r in results)
    false = sum(r.false_incidents for r in results)
    fbr = sum((r.false_by_rule for r in results), Counter())
    aucs = [r.auc for r in results if r.auc == r.auc]
    lines += ["", f"**Attacks detected: {det_all}/{tot_all} ({det_all / tot_all:.0%})**", "",
              f"Incidents raised: {inc}. Tied to a labelled attack: {true_inc}. Tied only to background scanning: {bg}. "
              f"False alarms: {false} ({false / total_logins * 10000:.1f} per 10,000 logins, "
              f"{false / (len(results) * 30):.2f} a day).",
              f"Precision (incidents that point at real malicious activity): {(true_inc + bg) / inc:.1%}." if inc else "",
              f"Risk score AUC (attacker logins vs normal logins): {sum(aucs) / len(aucs):.3f}." if aucs else "",
              "", "False alarms by rule: " + (", ".join(f"{k} {v}" for k, v in fbr.most_common()) or "none") + ".",
              f"{sum(r.false_vpn for r in results)} of the {false} false alarms involve a person's own privacy VPN, which "
              "exits in another country. Vigil flags the first hops and then learns the VPN as one of their usual "
              "places; listing known VPN providers in `trusted_asns` would remove most of the rest.",
              "", "The risk score separates attacker logins from normal ones almost perfectly here because the simulated "
              "attackers use new countries, new networks and scripted user agents. The look-alike takeover row is the "
              "honest gap: an attacker on a residential connection in the victim's own city, with an ordinary browser, "
              "during working hours, only collects the new-network and new-device points and stays under the alert "
              "threshold.", lookalike_note(results), ""]
    ex = [e for r in results for e in r.false_examples][:6]
    if ex:
        lines += ["Examples of false alarms (these are the cases a human would still need to look at):", ""]
        lines += [f"- {e}" for e in ex]
    return "\n".join(lines) + "\n"
