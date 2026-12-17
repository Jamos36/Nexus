"""What the behavior profiler is told about the organisation: who works where, their hours, which units' data their role needs, and the dated
records (tasking, surges, trips) that make a departure from the usual day expected.

`OrgView` is the only door the profiler reads this through, and this module imports nothing from the engine or the scenario. `OrgView.from_snapshot`
builds it from an OrgSnapshot (SCR-96: people, entitlements, tasking, domains, data_inventory, working_hours, need_to_know_units, local_hhmm), read by attribute only.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable

from .detection import outside
from .util import workday_date


_TOKEN = re.compile(r"[a-z][a-z0-9]{3,}")
# Words that name work in general rather than any one unit's work; they would make every unit's vocabulary overlap.
_GENERIC = frozenset({"team", "with", "that", "from", "this", "lead", "leads", "manager", "files", "file", "customer", "notes", "document", "control", "interface",
                      "results", "design", "field", "test", "access", "service", "account", "accounts", "plan", "floor", "zones", "secure", "office", "information",
                      "technology", "resources", "human", "systems", "engineering"})


def tokens(text: str) -> set[str]:
    return {t for t in _TOKEN.findall(text.lower()) if t not in _GENERIC}


@dataclass(frozen=True)
class Person:
    unit: str
    role: str
    hours: tuple[str, str]
    need_to_know_units: frozenset[str]


@dataclass(frozen=True)
class OrgView:
    company_domain: str
    people: dict[str, Person]
    # Dated records, dates inclusive ISO days: tasking {assignee, from, to, access_units}, surges {units, from, to}, travel {person, from, to}.
    tasking: tuple[dict, ...] = ()
    surges: tuple[dict, ...] = ()
    travel: tuple[dict, ...] = ()
    destination_kinds: dict[str, str] = field(default_factory=dict)
    unit_terms: dict[str, frozenset[str]] = field(default_factory=dict)
    local_hhmm: Callable[[str, str], str] | None = None  # (person, UTC timestamp) -> the person's wall-clock HH:MM

    @classmethod
    def from_snapshot(cls, snap, first_day: str, *, tasking=None, surges=(), travel=()) -> "OrgView":
        """`first_day` is the ISO date of workday 1, which dates the snapshot's tasking (from_day, to_day). A snapshot has no surge or trip calendar and
        lists only written tasking, so a caller with generated tasking records or a calendar passes them: tasking as {assignee, from_day, to_day, units}."""
        dated = lambda n: workday_date(first_day, n).isoformat()  # noqa: E731
        people = {pid: Person(p["org_unit"], p["role_id"], tuple(snap.working_hours(pid)), frozenset(snap.need_to_know_units(pid))) for pid, p in snap.people.items()}
        records = snap.tasking if tasking is None else tasking
        terms: dict[str, set[str]] = {}
        for item in snap.data_inventory.values():  # only the names of restricted files carry a unit's own vocabulary; unit names, titles and handbook words are everyone's
            if item["sensitivity"] == "restricted":
                terms.setdefault(item["owner_unit"], set()).update(tokens(item["path"].rsplit("/", 1)[-1].rsplit(".", 1)[0].replace("-", " ")))
        return cls(company_domain=snap.company_domain, people=people,
                   tasking=tuple({"assignee": t["assignee"], "from": t.get("from") or dated(t["from_day"]), "to": t.get("to") or dated(t["to_day"]),
                                "access_units": tuple(t.get("units", ()))} for t in records),
                   surges=tuple({"units": tuple(c["units"]), "from": c.get("from") or dated(c["from_day"]), "to": c.get("to") or dated(c["to_day"])} for c in surges),
                   travel=tuple({"person": t["employee"], "from": dated(t["from_day"]), "to": dated(t["to_day"])} for t in travel),
                   destination_kinds=outside.kinds_for(snap),
                   unit_terms={u: frozenset(t) for u, t in terms.items()}, local_hhmm=getattr(snap, "local_hhmm", None))

    def minute(self, who: str, ts: str) -> int:
        """Minutes since the person's local midnight for a UTC timestamp."""
        hhmm = self.local_hhmm(who, ts) if self.local_hhmm else ts[11:16]
        return int(hhmm[:2]) * 60 + int(hhmm[3:5])

    def person(self, who: str) -> Person | None:
        return self.people.get(who)

    def approved_units(self, who: str, day: str) -> frozenset[str]:
        """Other units' data the person's tasking names on this day, and nothing more."""
        out: set[str] = set()
        for t in self.tasking:
            if t["assignee"] == who and t["from"] <= day <= t["to"]:
                out |= set(t["access_units"])
        return frozenset(out)

    def in_surge(self, who: str, day: str) -> bool:
        p = self.people.get(who)
        return bool(p) and any(s["from"] <= day <= s["to"] and (not s["units"] or p.unit in s["units"]) for s in self.surges)

    def travelling(self, who: str, day: str) -> bool:
        return any(t["person"] == who and t["from"] <= day <= t["to"] for t in self.travel)
