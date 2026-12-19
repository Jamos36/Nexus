"""Schedules around the normal day: tasking records, surges, travel and remote logons (SCR-82 normal-weeks).

Tasking records are what a project or HR system would show a defender: who was assigned what, by whom, for which days, and which other
units' files the work needs. They are written in the scenario (`tasking`) or generated from the seed (`AUTO-` records). All of it is inert in groundhog mode, which repeats one day.
Everything here is a pure function of the scenario, so NPC routines stay repeatable. The ground-truth mark that makes a deviation benign
lives on the event's `truth.benign_deviation`, never in what `records_view` returns.
"""
from __future__ import annotations

from .scenario import defaults
from .util import rng


def _day_in(rec: dict, day: int) -> bool:
    return rec["from_day"] <= day <= rec["to_day"]


def _varied(sc: dict) -> bool:
    """Groundhog repeats one day exactly, so no dated record changes it."""
    return defaults(sc)["npc_mode"] == "varied"


def _auto_one(sc: dict, cfg: dict, e: dict, day: int, taken: set) -> dict | None:
    """The cross-department request this NPC draws on this day, or None. One seeded draw per person and day, so a lookup never builds anyone else's schedule."""
    rate = cfg["variation"]["cross_dept_rate"]
    if e["kind"] != "npc" or rate <= 0 or not _varied(sc):
        return None
    r = rng(cfg["npc_seed"], "auto-tasking", e["id"], day)
    if r.random() >= rate:
        return None
    role = next(x for x in sc["roles"] if x["id"] == e["role"])
    ntk = set(role.get("need_to_know", {}).get("units", [])) | {e["unit"]}
    foreign = sorted({s["owner_unit"] for s in sc["environment"]["shares"] if s["sensitivity"] != "public" and not s.get("honeytoken")} - ntk)
    if not foreign:
        return None
    unit = r.choice(foreign)
    people = sorted(x["id"] for x in sc["employees"] if x["unit"] == unit)
    rid = f"AUTO-{e['id']}-d{day}"
    while rid in taken:  # an explicit record may already use this name; a mark must name exactly one record
        rid += "-g"
    rec = {"id": rid, "system": "ticketing", "assignee": e["id"], "title": f"Cross-team data request: {unit}", "from_day": day, "to_day": day, "units": [unit], "reads": 2}
    if people:
        rec["requested_by"] = r.choice(people)
    return rec


def tasking(sc: dict) -> list[dict]:
    if not _varied(sc):
        return []
    cfg = defaults(sc)
    taken = {t["id"] for t in sc.get("tasking", [])}
    auto = [a for e in sc["employees"] for d in range(1, cfg["workdays"] + 1) if (a := _auto_one(sc, cfg, e, d, taken))]
    return list(sc.get("tasking", [])) + auto


def tasking_for(sc: dict, emp_id: str, day: int) -> list[dict]:
    if not _varied(sc):
        return []
    mine = [t for t in sc.get("tasking", []) if t["assignee"] == emp_id and _day_in(t, day)]
    e = next(x for x in sc["employees"] if x["id"] == emp_id)
    auto = _auto_one(sc, defaults(sc), e, day, {t["id"] for t in sc.get("tasking", [])})
    return mine + ([auto] if auto else [])


def surge_for(sc: dict, emp: dict, day: int) -> dict | None:
    if not _varied(sc):
        return None
    for s in sc.get("surges", []):
        if _day_in(s, day) and (not s.get("units") or emp["unit"] in s["units"]):
            return s
    return None


def travel_for(sc: dict, emp_id: str, day: int) -> dict | None:
    if not _varied(sc):
        return None
    return next((t for t in sc.get("travel", []) if t["employee"] == emp_id and _day_in(t, day)), None)


def records_view(sc: dict) -> dict:
    """What a defender can read in the project, HR and calendar systems. No ground truth: nothing here says which events are benign."""
    return {
        "tasking": [{"id": t["id"], "system": t.get("system", "ticketing"), "assignee": t["assignee"], "requested_by": t.get("requested_by"),
                     "title": t["title"], "from_day": t["from_day"], "to_day": t["to_day"], "access_units": t.get("units", [])} for t in tasking(sc)],
        "calendar": [{"id": s["id"], "name": s["name"], "units": s.get("units", []), "from_day": s["from_day"], "to_day": s["to_day"]} for s in sc.get("surges", []) if _varied(sc)],
        "travel": [{"id": t["id"], "employee": t["employee"], "location": t["location"], "from_day": t["from_day"], "to_day": t["to_day"]} for t in sc.get("travel", []) if _varied(sc)],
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
        out["travel"] = {"id": t["id"], "location": t["location"], "mode": t.get("mode", "travel"), "note": "You are away from the office today and log on remotely; this is approved."}
    return out or None
