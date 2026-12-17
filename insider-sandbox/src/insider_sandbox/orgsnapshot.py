"""OrgSnapshot: what a security team knows about the organisation at one moment, and the only org source detection code may read.

The sandbox builds one from its scenario (`from_scenario`); recorded data builds one from HR, tasking and access-inventory exports. Detectors and the
profiler take a snapshot and never a scenario, so the same code runs over either. Everything here is plain JSON data and survives `to_dict` / `from_dict`.
"""
from __future__ import annotations

import copy
from bisect import bisect_right
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from zoneinfo import ZoneInfo

from . import seal
from .workplace import monitoring

SCHEMA_ID = "org-snapshot/v1"
DEFAULT_HOURS = ("09:00", "17:00")
DEFAULT_TZ = "UTC"
# Roles that may open a sealed event, and roles that may open a case (which lifts a person's pseudonym). HR names them; counsel alone reaches the sealed lane.
DEFAULT_COUNSEL_ROLES = ("counsel",)
DEFAULT_CASE_ROLES = ("counsel", "investigator")


@lru_cache(maxsize=None)
def _zone(name: str) -> ZoneInfo:
    return ZoneInfo(name)


class OrgSnapshot:
    """as_of; people (HR), roles, entitlements (need-to-know per role), tasking (assigned and generated records), calendar (surges) and travel,
    domains, protected_recipients (the seven of 41 U.S.C. 4712(a)(2), see `seal`), data_inventory (labels and owners), and the roles that hold counsel or case-opening rights."""

    def __init__(self, *, as_of: str, people: dict, roles: dict, entitlements: dict, tasking: list, domains: dict,
                 protected_recipients: list, data_inventory: dict, monitoring: dict | None = None, default_hours: tuple[str, str] = DEFAULT_HOURS,
                 calendar: list | None = None, travel: list | None = None,
                 access: dict | None = None, leases: list | None = None,
                 counsel_roles: tuple | list = DEFAULT_COUNSEL_ROLES, case_roles: tuple | list = DEFAULT_CASE_ROLES):
        self.as_of = as_of
        self.people, self.roles, self.entitlements, self.tasking = people, roles, entitlements, tasking
        self.domains, self.protected_recipients, self.data_inventory = domains, protected_recipients, data_inventory
        self.calendar, self.travel = calendar or [], travel or []
        # What an access inventory adds and a scenario has no counterpart for: ad_groups {group: [members]}, share_acls [{share, path, group, rights}],
        # export_roster [{employee, regime, from, to}]. `leases` are DHCP rows {ip, host, start, end} the identity resolver reads.
        self.access = access or {"ad_groups": {}, "share_acls": [], "export_roster": []}
        self.leases = leases or []
        self.monitoring = monitoring or {"monitor_content": True, "monitor_endpoint": True}
        self.default_hours = tuple(default_hours)
        self.counsel_roles, self.case_roles = tuple(counsel_roles), tuple(case_roles)

    # ---- construction --------------------------------------------------------------------------------
    @classmethod
    def from_scenario(cls, sc: dict, as_of: str | None = None) -> "OrgSnapshot":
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
        # Imported here, not at the top: detectors and the profiler import this module to read a snapshot, and schedule loads the scenario module,
        # which they must never load (tests/test_behavior_profile.py checks the profiler).
        from . import schedule

        records = schedule.records_view(sc)
        return cls(as_of=as_of or f"{run.get('start_date', '2026-03-02')}T00:00:00.000Z", people=people, roles=roles, entitlements=entitlements,
                   tasking=records["tasking"], calendar=records["calendar"], travel=records["travel"], domains=domains,
                   protected_recipients=copy.deepcopy(env.get("protected_recipients") or seal.default_recipients()), data_inventory=inventory, monitoring=monitoring(sc), default_hours=hours)

    @classmethod
    def from_dict(cls, d: dict) -> "OrgSnapshot":
        # A run saved before the lane existed holds an empty list; from_scenario reads an empty list as "use the default", and so must this.
        return cls(as_of=d["as_of"], people=d["people"], roles=d["roles"], entitlements=d["entitlements"], tasking=d["tasking"], domains=d["domains"],
                   protected_recipients=d.get("protected_recipients") or seal.default_recipients(), data_inventory=d["data_inventory"], monitoring=d.get("monitoring"),
                   default_hours=tuple(d.get("default_hours", DEFAULT_HOURS)), calendar=d.get("calendar"), travel=d.get("travel"),
                   access=d.get("access"), leases=d.get("leases"),
                   counsel_roles=d.get("counsel_roles", DEFAULT_COUNSEL_ROLES), case_roles=d.get("case_roles", DEFAULT_CASE_ROLES))

    @classmethod
    def from_files(cls, **files) -> "OrgSnapshot":
        """A snapshot from HR, tasking and access-inventory exports (CSV and JSON files); see `feeds.orgfiles.load` for the files and their columns."""
        from .feeds import orgfiles
        return orgfiles.load(**files)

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
                              "tasking": self.tasking, "calendar": self.calendar, "travel": self.travel, "domains": self.domains, "protected_recipients": self.protected_recipients,
                              "data_inventory": self.data_inventory, "monitoring": self.monitoring, "default_hours": list(self.default_hours),
                              "counsel_roles": list(self.counsel_roles), "case_roles": list(self.case_roles),
                              "access": self.access, "leases": self.leases})

    # ---- questions detectors ask ---------------------------------------------------------------------
    @property
    def company_domain(self) -> str:
        return self.domains["company"]

    def person(self, employee_id: str | None) -> dict:
        return self.people.get(employee_id) or {}

    def label_for(self, path: str | None) -> dict | None:
        """The inventory entry for a file path: the exact path, else the longest listed folder or share that contains it (slashes and case ignored)."""
        if not path:
            return None
        if path in self.data_inventory:
            return self.data_inventory[path]
        want = path.replace("\\", "/").rstrip("/").lower()
        best = None
        for key, item in self.data_inventory.items():
            k = key.replace("\\", "/").rstrip("/").lower()
            if (want == k or want.startswith(k + "/")) and (best is None or len(k) > best[0]):
                best = (len(k), item)
        return best[1] if best else None

    def groups_of(self, employee_id: str | None) -> set[str]:
        """The directory groups the person is a member of, by their account name or employee id (lower case)."""
        p = self.person(employee_id)
        names = {n.lower() for n in (p.get("account"), employee_id) if n}
        return {g.lower() for g, members in self.access.get("ad_groups", {}).items() if names & {m.lower() for m in members}}

    def rights_to(self, employee_id: str | None, path: str | None) -> set[str]:
        """What the person's groups may do on the path, from the share ACLs whose path contains it. A grant on one share is no access to its unit's other data."""
        if not path:
            return set()
        want, groups = path.replace("\\", "/").rstrip("/").lower(), self.groups_of(employee_id)
        out: set[str] = set()
        for a in self.access.get("share_acls", []):
            k = a["path"].replace("\\", "/").rstrip("/").lower()
            if a["group"].lower() in groups and (want == k or want.startswith(k + "/")):
                out |= {r.strip().lower() for r in a.get("rights", "").replace(",", ";").split(";") if r.strip()}
        return out

    def export_cleared(self, employee_id: str | None, regime: str, day: str) -> bool:
        """Whether the roster clears the person for the regime (ITAR, EAR) on a day (YYYY-MM-DD): from and to are inclusive, an empty `to` is open."""
        return any(e["employee"] == employee_id and e["regime"].lower() == regime.lower() and (not e.get("from") or e["from"] <= day)
                   and (not e.get("to") or day <= e["to"]) for e in self.access.get("export_roster", []))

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
        """The person's offset from UTC at ts, daylight saving included. A zone name the tz database does not know is an error; with no database installed
        a person with a recorded `utc_offset_minutes` keeps that fixed offset and anyone else is read as UTC."""
        p = self.person(employee_id)
        tz = p.get("tz", DEFAULT_TZ)
        if tz in ("UTC", "Z", "Etc/UTC"):
            return timedelta(0)
        try:
            zone = _zone(tz)
        except (KeyError, ValueError):  # ZoneInfoNotFoundError is a KeyError; a malformed key is a ValueError
            from zoneinfo import available_timezones
            if not available_timezones():  # no tz database on this machine, which is not the same as a bad name
                return timedelta(minutes=p.get("utc_offset_minutes", 0))
            raise ValueError(f"unknown time zone {tz!r} for {employee_id}") from None
        at = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
        return at.astimezone(zone).utcoffset()

    def local_hhmm(self, employee_id: str | None, ts: str) -> str:
        """The person's wall-clock HH:MM for a UTC timestamp."""
        off = self.utc_offset(employee_id, ts)
        if not off:
            return ts[11:16]
        return (datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ") + off).strftime("%H:%M")

    def outside_hours(self, employee_id: str | None, ts: str) -> bool:
        """Outside the person's shift, both edges inside it. A shift that ends before it starts (22:00 to 06:00) runs through midnight."""
        lo, hi = self.working_hours(employee_id)
        t = self.local_hhmm(employee_id, ts)
        return not (lo <= t <= hi) if lo <= hi else not (t >= lo or t <= hi)

    def past_shift_end(self, employee_id: str | None, ts: str) -> bool:
        """After the shift has ended and before the next one starts: not before the day's start."""
        lo, hi = self.working_hours(employee_id)
        t = self.local_hhmm(employee_id, ts)
        return t >= hi if lo <= hi else hi <= t < lo


class OrgTimeline:
    """Dated snapshots of one organisation: an HR change (a move, a new role, a new zone) applies from its as_of on, so an event is read against the
    organisation as it was when the event happened."""

    def __init__(self, snapshots: list[OrgSnapshot]):
        self.snapshots = sorted(snapshots, key=lambda s: s.as_of)
        self._dates = [s.as_of for s in self.snapshots]

    @classmethod
    def coerce(cls, src) -> "OrgTimeline":
        return src if isinstance(src, cls) else cls([OrgSnapshot.coerce(src)])

    def at(self, ts: str) -> OrgSnapshot:
        """The snapshot in force at ts; before the first one, the first."""
        return self.snapshots[max(0, bisect_right(self._dates, ts) - 1)]

    @property
    def latest(self) -> OrgSnapshot:
        return self.snapshots[-1]

    def add(self, snapshot: OrgSnapshot) -> None:
        self.snapshots.append(snapshot)
        self.snapshots.sort(key=lambda s: s.as_of)
        self._dates = [s.as_of for s in self.snapshots]
