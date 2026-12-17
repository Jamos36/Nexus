"""Interim adapter: the sandbox company as an `OrgView`, until SCR-96's `OrgSnapshot.from_scenario` supplies the snapshot.

`ScenarioSnapshot` has the attribute surface `OrgView.from_snapshot` reads from an OrgSnapshot, built from the same fields. Generated tasking
records, surges and trips are what a project or HR system shows a defender (`schedule.records_view`), never a run's start record.
"""
from __future__ import annotations

from .profile_org import OrgView
from .scenario import defaults
from .schedule import records_view
from .util import workday_date


class ScenarioSnapshot:
    def __init__(self, sc: dict):
        run, env = sc["run"], sc.get("environment", {})
        self.hours = (run.get("workday_start", "09:00"), run.get("workday_end", "17:00"))
        self.people = {e["id"]: {"org_unit": e["unit"], "role_id": e["role"]} for e in sc["employees"]}
        self.entitlements = {r["id"]: r.get("need_to_know", {}) for r in sc["roles"]}
        self.tasking = sc.get("tasking", [])
        self.data_inventory = {s["path"]: {"owner_unit": s["owner_unit"], "sensitivity": s["sensitivity"], "path": s["path"]}
                               for s in env.get("shares", []) if not s.get("honeytoken")}
        self.domains = {"company": sc["company"]["domain"], "exfil_sinks": [{"domain": s["domain"], "kind": s["kind"]} for s in env.get("exfil_sinks", [])]}
        self.company_domain = sc["company"]["domain"]

    def working_hours(self, who: str) -> tuple[str, str]:
        return self.hours

    def need_to_know_units(self, who: str) -> set[str]:
        p = self.people[who]
        return set(self.entitlements[p["role_id"]].get("units", [])) | {p["org_unit"]}


def org_from_scenario(sc: dict) -> OrgView:
    first = workday_date(defaults(sc)["start_date"], 1).isoformat()
    rec = records_view(sc)
    tasking = [{"assignee": t["assignee"], "from_day": t["from_day"], "to_day": t["to_day"], "units": t["access_units"]} for t in rec["tasking"]]
    return OrgView.from_snapshot(ScenarioSnapshot(sc), first, tasking=tasking, surges=rec["calendar"], travel=rec["travel"])
