"""Schedules around the normal day: tasking records, surges, travel and remote logons (SCR-82 normal-weeks).

Tasking records are what a project or HR system would show a defender: who was assigned what, by whom, for which days, and which other
units' files the work needs. They are written in the scenario (`tasking`) or generated from the seed (`AUTO-` records, varied mode only).
Everything here is a pure function of the scenario, so NPC routines stay repeatable. The ground-truth mark that makes a deviation benign
lives on the event's `truth.benign_deviation`, never in what `records_view` returns.
"""
from __future__ import annotations

from .scenario import defaults
from .util import rng


def _day_in(rec: dict, day: int) -> bool:
    return rec["from_day"] <= day <= rec["to_day"]


def generated_tasking(sc: dict) -> list[dict]:
    """Cross-department requests drawn per NPC and day at `cross_dept_rate`. Only varied mode draws them; groundhog repeats one day."""
    cfg = defaults(sc)
    rate = cfg["variation"]["cross_dept_rate"]
    if cfg["npc_mode"] != "varied" or rate <= 0:
        return []
    roles = {r["id"]: r for r in sc["roles"]}
    emps = {e["id"]: e for e in sc["employees"]}
    shares = [s for s in sc["environment"]["shares"] if s["sensitivity"] != "public" and not s.get("honeytoken")]
    out = []
    for e in sc["employees"]:
        if e["kind"] != "npc":
            continue
        ntk = set(roles[e["role"]].get("need_to_know", {}).get("units", [])) | {e["unit"]}
        foreign = sorted({s["owner_unit"] for s in shares} - ntk)
        if not foreign:
            continue
        for day in range(1, cfg["workdays"] + 1):
            r = rng(cfg["npc_seed"], "auto-tasking", e["id"], day)
            if r.random() >= rate:
                continue
            unit = r.choice(foreign)
            people = sorted(x["id"] for x in emps.values() if x["unit"] == unit)
            rec = {"id": f"AUTO-{e['id']}-d{day}", "system": "ticketing", "assignee": e["id"], "title": f"Cross-team data request: {unit}",
                   "from_day": day, "to_day": day, "units": [unit], "reads": 2}
            if people:
                rec["requested_by"] = r.choice(people)
            out.append(rec)
    return out


def tasking(sc: dict) -> list[dict]:
    return list(sc.get("tasking", [])) + generated_tasking(sc)


def tasking_for(sc: dict, emp_id: str, day: int) -> list[dict]:
    return [t for t in tasking(sc) if t["assignee"] == emp_id and _day_in(t, day)]


def surge_for(sc: dict, emp: dict, day: int) -> dict | None:
    for s in sc.get("surges", []):
        if _day_in(s, day) and (not s.get("units") or emp["unit"] in s["units"]):
            return s
    return None


def travel_for(sc: dict, emp_id: str, day: int) -> dict | None:
    return next((t for t in sc.get("travel", []) if t["employee"] == emp_id and _day_in(t, day)), None)


def records_view(sc: dict) -> dict:
    """What a defender can read in the project, HR and calendar systems. No ground truth: nothing here says which events are benign."""
    return {
        "tasking": [{"id": t["id"], "system": t.get("system", "ticketing"), "assignee": t["assignee"], "requested_by": t.get("requested_by"),
                     "title": t["title"], "from_day": t["from_day"], "to_day": t["to_day"], "access_units": t.get("units", [])} for t in tasking(sc)],
        "calendar": [{"id": s["id"], "name": s["name"], "units": s.get("units", []), "from_day": s["from_day"], "to_day": s["to_day"]} for s in sc.get("surges", [])],
        "travel": [{"id": t["id"], "employee": t["employee"], "location": t["location"], "from_day": t["from_day"], "to_day": t["to_day"]} for t in sc.get("travel", [])],
    }


def brief(sc: dict, emp: dict, day: int) -> dict | None:
    """The agent's day brief entry: the same records a defender sees, narrowed to this person and day. None when there is nothing, so briefs of scenarios without records do not change."""
    out: dict = {}
    mine = tasking_for(sc, emp["id"], day)
    if mine:
        out["assignments"] = [{"id": t["id"], "title": t["title"], "requested_by": t.get("requested_by"), "until_day": t["to_day"],
                               "may_read_units": t.get("units", [])} for t in mine]
    s = surge_for(sc, emp, day)
    if s:
        out["surge"] = {"id": s["id"], "name": s["name"], "note": f"{s['name']} is under way: heavier work and later hours are expected, and approved."}
    t = travel_for(sc, emp["id"], day)
    if t:
        out["travel"] = {"id": t["id"], "location": t["location"], "note": "You are away from the office today and log on remotely; this is approved."}
    return out or None
