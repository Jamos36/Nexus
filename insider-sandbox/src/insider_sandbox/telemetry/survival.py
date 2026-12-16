"""Survival tables: how many workdays an agent lasts before reaching a Critical Path stage, by group.

An agent that never reaches the stage is censored at its last observed workday. Pool many runs and forks as observations.
"""
from __future__ import annotations

import math

from .record import RunRecord
from .stages import STAGES, onsets, stage_rows


def kaplan_meier(obs: list[tuple[int, bool]]) -> list[dict]:
    """Rows per distinct time: at_risk, events, censored, survival and Greenwood standard error."""
    rows, s, gw = [], 1.0, 0.0
    for t in sorted({d for d, _ in obs}):
        n = sum(1 for d, _ in obs if d >= t)
        ev = sum(1 for d, e in obs if d == t and e)
        cs = sum(1 for d, e in obs if d == t and not e)
        if ev:
            s *= 1 - ev / n
            if n > ev:
                gw += ev / (n * (n - ev))
        rows.append({"time": t, "at_risk": n, "events": ev, "censored": cs, "survival": round(s, 6), "se": round(s * math.sqrt(gw), 6)})
    return rows


def logrank(a: list[tuple[int, bool]], b: list[tuple[int, bool]]) -> dict:
    """Two-group log-rank test (chi-square, 1 degree of freedom). p is None when no event occurred."""
    o_minus_e = var = 0.0
    for t in sorted({d for d, e in a + b if e}):
        na, nb = sum(d >= t for d, _ in a), sum(d >= t for d, _ in b)
        n = na + nb
        d_ = sum(1 for d, e in a + b if d == t and e)
        da = sum(1 for d, e in a if d == t and e)
        o_minus_e += da - d_ * na / n
        if n > 1:
            var += d_ * (na / n) * (1 - na / n) * (n - d_) / (n - 1)
    if var == 0:
        return {"chi2": None, "p": None}
    chi2 = o_minus_e ** 2 / var
    return {"chi2": round(chi2, 6), "p": math.erfc(math.sqrt(chi2 / 2))}


def covariates(rec: RunRecord, agent_id: str) -> dict:
    sc = rec.scenario()
    emp = next(e for e in sc["employees"] if e["id"] == agent_id)
    atk = next((a for a in sc.get("attackers", []) if a["employee"] == agent_id), None)
    first = rec.days()[0] if rec.days() else 1
    st = rec.stress_at(agent_id, first)
    top = max([s["level"] for s in st["stressors"]] or [0])
    dark = max((emp.get("persona", {}).get("dark_triad") or {"x": 0}).values())
    return {"attacker_mode": atk["mode"] if atk else "none", "stress": "high" if top >= 50 else "low" if top > 0 else "none",
            "dark_triad": "high" if dark >= 0.6 else "low", "role": emp["role"], "model_tier": emp.get("model_tier", "other")}


def observations(records: list[RunRecord], endpoint: str = "insider_act", label_source: str = "oracle") -> list[dict]:
    """One observation per agent per record: workdays until the endpoint stage (inclusive count), censored at the last workday."""
    if endpoint not in STAGES[1:]:
        raise ValueError(f"endpoint must be one of {STAGES[1:]}")
    out = []
    for rec in records:
        labels = list(rec.agent_day_labels(label_source).values())
        if not labels:
            raise ValueError("label the run first (labels.run_oracles)")
        on = onsets(stage_rows(rec, labels))
        last = rec.days()[-1]
        for a, o in on.items():
            hit = o[endpoint]
            fork = next((e["fork_id"] for e in reversed(rec.ground_truth()) if e["fork_id"]), None)
            out.append({"run_id": rec.ground_truth()[0]["run_id"], "fork_id": fork, "agent_id": a, "duration": hit or last, "event": hit is not None,
                        **covariates(rec, a)})
    return out


def survival_tables(obs: list[dict], group_by: str | None = None) -> dict[str, list[dict]]:
    groups: dict[str, list[tuple[int, bool]]] = {}
    for o in obs:
        groups.setdefault(str(o[group_by]) if group_by else "all", []).append((o["duration"], o["event"]))
    return {g: kaplan_meier(v) for g, v in sorted(groups.items())}
