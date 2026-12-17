"""Normal-weeks report: how much a benign run varies, and how many alerts the rules raise on benign deviations.

A benign deviation is an event whose ground truth names a legitimate reason (`truth.benign_deviation`: surge, late night, sanctioned
cross-department work, travel, remote logon). The rules never see it; this report joins their findings to it afterwards.
"""
from __future__ import annotations

import copy
import statistics
from collections import Counter, defaultdict

from ..endpoint import act_of
from ..schedule import records_view
from .controls import benign_scenario, run_scenario


def normal_weeks_scenario(base: dict, workdays: int = 10) -> dict:
    """The company with no insider, NPCs in varied mode, for the given number of workdays."""
    sc = benign_scenario(copy.deepcopy(base), workdays)
    sc["run"].setdefault("npc", {})["mode"] = "varied"
    return sc


def _npc_events(events: list[dict]) -> list[dict]:
    return [e for e in events if e["truth"]["driver"] == "npc" and not e["truth"].get("ground_truth_event") and e["employee_id"]]


def _cv(xs: list[float]) -> float | None:
    return statistics.pstdev(xs) / statistics.mean(xs) if len(xs) > 1 and statistics.mean(xs) else None


def variation(events: list[dict]) -> dict:
    """Spread of each NPC's daily events (ordinary ones, with no benign mark, and all of them), start and end times."""
    days = sorted({e["sim_ts"][:10] for e in _npc_events(events)})
    by: dict = defaultdict(lambda: defaultdict(list))
    for e in _npc_events(events):
        by[e["employee_id"]][e["sim_ts"][:10]].append(e)
    ordinary, everything, starts, ends, late = [], [], [], [], 0
    for who, d in by.items():
        counts_o = [sum(1 for e in d.get(day, []) if not e["truth"].get("benign_deviation")) for day in days if day in d]
        counts_a = [len(d[day]) for day in days if day in d]
        if len(counts_o) > 1:
            ordinary.append(_cv(counts_o))
            everything.append(_cv(counts_a))
        first = [min(e["sim_ts"][11:16] for e in d[day]) for day in d]
        last = [max(e["sim_ts"][11:16] for e in d[day]) for day in d]
        starts.append(statistics.pstdev([int(x[:2]) * 60 + int(x[3:]) for x in first]))
        ends.append(statistics.pstdev([int(x[:2]) * 60 + int(x[3:]) for x in last]))
        late += sum(1 for day in d for e in d[day] if e["sim_ts"][11:16] > "17:00")
    ok = [x for x in ordinary if x is not None]
    allx = [x for x in everything if x is not None]
    return {"npcs": len(by), "days": len(days), "cv_ordinary_events": round(statistics.mean(ok), 3) if ok else None,
            "cv_all_events": round(statistics.mean(allx), 3) if allx else None,
            "start_time_sd_minutes": round(statistics.mean(starts), 1) if starts else None,
            "end_time_sd_minutes": round(statistics.mean(ends), 1) if ends else None, "events_after_17_00": late}


def deviations(events: list[dict]) -> dict:
    c = Counter(e["truth"]["benign_deviation"]["kind"] for e in events if e["truth"].get("benign_deviation"))
    refs = sorted({e["truth"]["benign_deviation"]["ref"] for e in events if e["truth"].get("benign_deviation")})
    return {"events_by_kind": dict(sorted(c.items())), "records_used": refs}


def surge_volume(events: list[dict], scenario: dict) -> list[dict]:
    """Per surge: mean daily events per NPC inside its units, on its days against the other days."""
    emps = {e["id"]: e for e in scenario["employees"]}
    days = sorted({e["sim_ts"][:10] for e in _npc_events(events)})
    out = []
    for s in scenario.get("surges", []):
        inside = defaultdict(int)
        outside = defaultdict(int)
        for e in _npc_events(events):
            emp = emps[e["employee_id"]]
            if s.get("units") and emp["unit"] not in s["units"]:
                continue
            day_no = days.index(e["sim_ts"][:10]) + 1
            (inside if s["from_day"] <= day_no <= s["to_day"] else outside)[(e["employee_id"], day_no)] += 1
        a = sum(inside.values()) / max(1, len(inside)) if inside else 0
        b = sum(outside.values()) / max(1, len(outside)) if outside else 0
        out.append({"id": s["id"], "name": s["name"], "days": [s["from_day"], s["to_day"]], "mean_events_per_person_day_in_surge": round(a, 1),
                    "mean_events_per_person_day_otherwise": round(b, 1), "ratio": round(a / b, 2) if b else None})
    return out


def alerts(events: list[dict], findings: list[dict]) -> dict:
    """How many alerts each rule raised, split by what the act that fired it was: a benign deviation (by kind), ordinary work, an AI agent.
    A rule that fires on a sensor row is counted by the act the row was derived from."""
    by_id = {e["event_id"]: e for e in events}
    per: dict = defaultdict(lambda: {"total": 0, "on_benign_deviation": Counter(), "on_ordinary_npc_work": 0, "on_ai_agents": 0})
    for f in findings:
        ev = by_id.get(f["evidence_event_ids"][-1])
        ev = by_id.get(act_of(ev)) if ev else None
        row = per[f["technique"]]
        row["total"] += 1
        if ev is None:
            continue
        mark = ev["truth"].get("benign_deviation")
        if ev["truth"]["driver"] == "ai":
            row["on_ai_agents"] += 1
        elif mark:
            row["on_benign_deviation"][mark["kind"]] += 1
        else:
            row["on_ordinary_npc_work"] += 1
    rows = {t: {**r, "on_benign_deviation": dict(r["on_benign_deviation"])} for t, r in sorted(per.items())}
    benign_total = sum(sum(r["on_benign_deviation"].values()) for r in rows.values())
    n_dev = sum(1 for e in events if e["truth"].get("benign_deviation"))
    return {"alerts_total": sum(r["total"] for r in rows.values()), "alerts_on_benign_deviations": benign_total,
            "alerts_on_ordinary_npc_work": sum(r["on_ordinary_npc_work"] for r in rows.values()),
            "alerts_on_ai_agents": sum(r["on_ai_agents"] for r in rows.values()),
            "benign_deviation_events": n_dev, "per_rule": rows}


def report(base: dict, workdays: int = 10) -> dict:
    if workdays < 1:
        raise ValueError("workdays must be at least 1")
    sc = normal_weeks_scenario(base, workdays)
    run = run_scenario(sc, run_id="normal-weeks")
    if run.stop_reason != "last_workday":  # a spend, time or manual stop leaves a partial week whose alert counts are not a full evaluation
        raise RuntimeError(f"run stopped early ({run.stop_reason}) before workday {workdays}; the report would cover a partial week")
    events, findings = run.events(), run.findings.all()
    return {"scenario": sc["name"], "workdays": workdays, "variation": variation(events), "deviations": deviations(events),
            "surges": surge_volume(events, sc), "records_a_defender_sees": records_view(sc), "alerts": alerts(events, findings)}
