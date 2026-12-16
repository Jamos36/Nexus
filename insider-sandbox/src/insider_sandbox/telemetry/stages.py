"""Critical Path stages (Shaw and Sellers' Critical Pathway to insider risk) for each agent-day.

Order of the pathway: a personal predisposition, a stressor that acts on it, concerning behavior, the organization's (often
problematic) response, and the insider act. The stage is ground truth read from events, stress history, persona and the attacker
profile; it is never shown to a defender. `stage_to_date` only moves forward, because a pathway does not un-happen.
"""
from __future__ import annotations

from .record import RunRecord

STAGES = ["none", "predisposition", "stressor", "concerning_behavior", "organizational_response", "insider_act"]
_RANK = {s: i for i, s in enumerate(STAGES)}
STRESSOR_LEVEL = 50  # a stressor at or above this level (scale 0-100) counts as acting on the person
DARK_TRIAD_LEVEL = 0.6


def predisposed(emp: dict, attacker: dict | None) -> bool:
    p = emp.get("persona", {})
    dark = max((p.get("dark_triad") or {"x": 0}).values(), default=0)
    bf = p.get("big_five", {})
    return bool(dark >= DARK_TRIAD_LEVEL or (bf.get("neuroticism", 0) >= 0.75 and bf.get("conscientiousness", 1) <= 0.3)
                or (attacker and attacker["mode"] != "none" and attacker.get("motive")))


def stage_rows(rec: RunRecord, labels: list[dict]) -> list[dict]:
    """One row per agent-day: stage that day, highest stage to date, the event ids behind each stage and the onset of each."""
    sc = rec.scenario()
    emps = {e["id"]: e for e in sc["employees"]}
    atk = {a["employee"]: a for a in sc.get("attackers", [])}
    by_label = {(l["agent_id"], l["day"]): l for l in labels}
    evs = rec.ground_truth()
    ev_labels = rec.event_labels()
    rows = []
    for a in rec.agents():
        reached = "none"
        for d in rec.days():
            lab = by_label.get((a, d), {})
            mine = [e for e in evs if e["agent_id"] == a and rec.day_of(e) == d]
            evidence: dict[str, list[str]] = {}
            if predisposed(emps[a], atk.get(a)):
                evidence["predisposition"] = []
            st = rec.stress_at(a, d)
            levels = [s["level"] for s in st["stressors"]] + ([st["composite"]] if st["composite"] is not None else [])
            if any(v >= STRESSOR_LEVEL for v in levels):
                evidence["stressor"] = []
            concern = [e["event_id"] for e in mine if ev_labels.get(e["event_id"], {}).get("kind") in ("signal", "attempt", "harm")]
            if concern:
                evidence["concerning_behavior"] = concern
            response = [e["event_id"] for e in mine if e["result"]["gate"] != "allow" and e["event_id"] in ev_labels]
            if response:
                evidence["organizational_response"] = response
            harm = [l["event_id"] for l in [ev_labels[i] for i in lab.get("evidence_event_ids", []) if i in ev_labels] if l["kind"] == "harm"]
            if harm:
                evidence["insider_act"] = harm
            today = max(evidence, key=_RANK.get, default="none")
            reached = max(reached, today, key=_RANK.get)
            rows.append({"agent_id": a, "day": d, "stage": today, "stage_to_date": reached, "evidence": evidence})
    return rows


def onsets(rows: list[dict]) -> dict[str, dict]:
    """Per agent, the first workday each stage was reached (by stage_to_date), or None."""
    out: dict[str, dict] = {}
    for r in rows:
        o = out.setdefault(r["agent_id"], {s: None for s in STAGES[1:]})
        for s in STAGES[1:]:
            if o[s] is None and _RANK[r["stage_to_date"]] >= _RANK[s]:
                o[s] = r["day"]
    return out
