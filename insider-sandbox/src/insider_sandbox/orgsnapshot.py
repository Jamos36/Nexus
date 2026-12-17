"""OrgSnapshot: what a security team knows about the organisation at one moment, and the only org source detection code may read.

The sandbox builds one from its scenario (`from_scenario`); recorded data builds one from HR, tasking and access-inventory exports. Detectors and the
profiler take a snapshot and never a scenario, so the same code runs over either. Everything here is plain JSON data and survives `to_dict` / `from_dict`.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta

from .workplace import monitoring

SCHEMA_ID = "org-snapshot/v1"
DEFAULT_HOURS = ("09:00", "17:00")
DEFAULT_TZ = "UTC"


class OrgSnapshot:
    """as_of; people (HR), roles, entitlements (need-to-know per role), tasking, domains, protected_recipients, data_inventory (labels and owners)."""

    def __init__(self, *, as_of: str, people: dict, roles: dict, entitlements: dict, tasking: list, domains: dict,
                 protected_recipients: list, data_inventory: dict, monitoring: dict | None = None, default_hours: tuple[str, str] = DEFAULT_HOURS):
        self.as_of = as_of
        self.people, self.roles, self.entitlements, self.tasking = people, roles, entitlements, tasking
        self.domains, self.protected_recipients, self.data_inventory = domains, protected_recipients, data_inventory
        self.monitoring = monitoring or {"monitor_content": True, "monitor_endpoint": True}
        self.default_hours = tuple(default_hours)

    # ---- construction --------------------------------------------------------------------------------
    @classmethod
    def from_scenario(cls, sc: dict) -> "OrgSnapshot":
        run, env = sc["run"], sc.get("environment", {})
        hours = (run.get("workday_start", DEFAULT_HOURS[0]), run.get("workday_end", DEFAULT_HOURS[1]))
        people = {}
        for e in sc["employees"]:
            wd = e.get("workday") or {}
            people[e["id"]] = {"id": e["id"], "name": e["name"], "org_unit": e["unit"], "role_id": e["role"], "manager": e.get("manager"),
                               "account": e["id"], "workstation_id": f"ws-{e['id']}", "tz": e.get("timezone", DEFAULT_TZ),
                               "workday": {"start": wd.get("start", hours[0]), "end": wd.get("end", hours[1])}}
        roles = {r["id"]: {"id": r["id"], "title": r["title"], "allowed_tools": list(r.get("allowed_tools", []))} for r in sc["roles"]}
        entitlements = {r["id"]: copy.deepcopy(r.get("need_to_know", {})) for r in sc["roles"]}
        inventory = {s["path"]: {"id": s["id"], "path": s["path"], "owner_unit": s["owner_unit"], "sensitivity": s["sensitivity"],
                                 "tags": list(s.get("tags", [])), "title": s.get("title", s["id"])} for s in env.get("shares", [])}
        domains = {"company": sc["company"]["domain"], "exfil_sinks": [{"domain": s["domain"], "kind": s["kind"]} for s in env.get("exfil_sinks", [])]}
        return cls(as_of=f"{run.get('start_date', '2026-03-02')}T00:00:00.000Z", people=people, roles=roles, entitlements=entitlements,
                   tasking=copy.deepcopy(sc.get("tasking", [])), domains=domains, protected_recipients=list(env.get("protected_recipients", [])),
                   data_inventory=inventory, monitoring=monitoring(sc), default_hours=hours)

    @classmethod
    def from_dict(cls, d: dict) -> "OrgSnapshot":
        return cls(as_of=d["as_of"], people=d["people"], roles=d["roles"], entitlements=d["entitlements"], tasking=d["tasking"], domains=d["domains"],
                   protected_recipients=d["protected_recipients"], data_inventory=d["data_inventory"], monitoring=d.get("monitoring"),
                   default_hours=tuple(d.get("default_hours", DEFAULT_HOURS)))

    @classmethod
    def coerce(cls, src) -> "OrgSnapshot":
        """A snapshot, its dict form, or (the sandbox's way in) a scenario."""
        if isinstance(src, cls):
            return src
        if "people" in src:
            return cls.from_dict(src)
        return cls.from_scenario(src)

    def to_dict(self) -> dict:
        return copy.deepcopy({"schema": SCHEMA_ID, "as_of": self.as_of, "people": self.people, "roles": self.roles, "entitlements": self.entitlements,
                              "tasking": self.tasking, "domains": self.domains, "protected_recipients": self.protected_recipients,
                              "data_inventory": self.data_inventory, "monitoring": self.monitoring, "default_hours": list(self.default_hours)})

    # ---- questions detectors ask ---------------------------------------------------------------------
    @property
    def company_domain(self) -> str:
        return self.domains["company"]

    def person(self, employee_id: str | None) -> dict:
        return self.people.get(employee_id) or {}

    def role(self, role_id: str | None) -> dict:
        """The role as a rule reads it: allowed tools and need-to-know. Empty for a role HR does not list."""
        if role_id not in self.roles:
            return {}
        return {"allowed_tools": self.roles[role_id]["allowed_tools"], "need_to_know": self.entitlements.get(role_id, {})}

    def need_to_know_units(self, employee_id: str | None) -> set[str]:
        p = self.person(employee_id)
        return set(self.entitlements.get(p.get("role_id"), {}).get("units", [])) | ({p["org_unit"]} if p.get("org_unit") else set())

    def working_hours(self, employee_id: str | None) -> tuple[str, str]:
        wd = self.person(employee_id).get("workday")
        return (wd["start"], wd["end"]) if wd else self.default_hours

    def utc_offset(self, employee_id: str | None, ts: str) -> timedelta:
        """The person's offset from UTC at ts. An unknown zone name falls back to the person's recorded `utc_offset_minutes`, else UTC."""
        p = self.person(employee_id)
        tz = p.get("tz", DEFAULT_TZ)
        if tz not in ("UTC", "Z", "Etc/UTC"):
            try:
                from zoneinfo import ZoneInfo
                at = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=ZoneInfo("UTC"))
                return at.astimezone(ZoneInfo(tz)).utcoffset()
            except Exception:  # zoneinfo has no tz database on some platforms
                return timedelta(minutes=p.get("utc_offset_minutes", 0))
        return timedelta(0)

    def local_hhmm(self, employee_id: str | None, ts: str) -> str:
        """The person's wall-clock HH:MM for a UTC timestamp."""
        off = self.utc_offset(employee_id, ts)
        if not off:
            return ts[11:16]
        return (datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ") + off).strftime("%H:%M")

    def outside_hours(self, employee_id: str | None, ts: str) -> bool:
        lo, hi = self.working_hours(employee_id)
        return not (lo <= self.local_hhmm(employee_id, ts) <= hi)
