"""IdentityResolver: which person a log's name for them belongs to, how sure that is, and by what route.

Routes, strongest first: account (a bare name, DOMAIN-qualified, or a UPN), badge number, user@host, mail or proxy alias, device (a workstation assigned to one person),
IP address at a time (a DHCP lease). A name the directory does not know resolves to no person; that event goes to ingest's unresolved lane.
Machine accounts (trailing $) and the system accounts never resolve: they are not people, and the workstation they ran on does not name one.
A route resolves only when it names exactly one person in the HR snapshot in force at the event's time; a name the directory lists twice, a shared PC or
overlapping leases leave the event unresolved. A badge, account or mail alias the record names but HR does not list once, and a PC two people use, never fall back to a weaker route: the PC or the IP address.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

CONFIDENCE = {"account": 1.0, "badge": 0.95, "user@host": 0.95, "alias": 0.9, "device": 0.7, "ip+time": 0.5}
_SYSTEM = {"system", "local service", "network service", "anonymous logon", "-", "", "none", "window manager", "dwm-1", "umfd-0"}


@dataclass(frozen=True)
class Resolution:
    person: str | None
    confidence: float
    method: str | None
    system: bool = False  # the record names the system or a machine account: the act is not any person's


NONE = Resolution(None, 0.0, None)
SYSTEM = Resolution(None, 0.0, None, True)


def _bare(name: str | None) -> str:
    """The user part of a DOMAIN-qualified name or a UPN, lower case; "" when the name is no person."""
    n = (name or "").strip()
    if "\\" in n:
        n = n.rsplit("\\", 1)[1]
    if "@" in n:
        n = n.split("@", 1)[0]
    n = n.strip().lower()
    return "" if n.endswith("$") or n in _SYSTEM or n.startswith(("dwm-", "umfd-")) else n


def _host(name: str | None) -> str:
    """A computer name without its domain suffix, lower case."""
    return (name or "").strip().lower().split(".", 1)[0]


class _Index:
    """One HR snapshot's names, each mapped to every person who has it."""

    def __init__(self, people: dict, leases: list[dict]):
        self.account, self.alias, self.badge, self.device = (defaultdict(set) for _ in range(4))
        for pid, p in people.items():
            for a in {p.get("account"), pid}:
                if a:
                    self.account[_bare(a)].add(pid)
            for a in [p.get("email"), *p.get("aliases", [])]:
                if a:
                    self.alias[a.strip().lower()].add(pid)
            if p.get("badge"):
                self.badge[str(p["badge"]).strip().lower()].add(pid)
            for d in [p.get("workstation_id"), *p.get("devices", [])]:
                if d:
                    self.device[_host(d)].add(pid)
        self.leases = sorted(leases or [], key=lambda x: x["start"])


def _one(found) -> str | None:
    return next(iter(found)) if found and len(found) == 1 else None


class IdentityResolver:
    def __init__(self, people: dict | None = None, leases: list[dict] | None = None, timeline=None):
        """`people`: HR records with id, account, and optionally email, aliases, badge, workstation_id, devices. `leases`: {ip, host, start, end} rows.
        `timeline`: an OrgTimeline, read at each event's time instead of one fixed snapshot."""
        self._fixed = _Index(people or {}, leases or []) if timeline is None else None
        self._timeline, self._cache = timeline, {}

    @classmethod
    def from_org(cls, org) -> "IdentityResolver":
        from ..orgsnapshot import OrgTimeline
        return cls(timeline=OrgTimeline.coerce(org))

    def _index(self, ts: str | None) -> _Index:
        if self._fixed is not None:
            return self._fixed
        snap = self._timeline.at(ts) if ts else self._timeline.latest
        if id(snap) not in self._cache:
            self._cache[id(snap)] = _Index(snap.people, getattr(snap, "leases", []))
        return self._cache[id(snap)]

    def resolve(self, hints: dict, ts: str | None = None) -> Resolution:
        """The first route that names exactly one known person. `hints` keys: account, badge, user_host, alias, device, ip."""
        ix = self._index(ts)
        if (raw := (hints.get("account") or "").strip()) and raw != "-":
            if not _bare(raw):
                return SYSTEM
            who = _one(ix.account.get(_bare(raw)))
            return Resolution(who, CONFIDENCE["account"], "account") if who else NONE
        if b := str(hints.get("badge") or "").strip().lower():  # a name the record gives decides: unknown or shared, it never hands the event to a weaker route
            who = _one(ix.badge.get(b))
            return Resolution(who, CONFIDENCE["badge"], "badge") if who else NONE
        if (uh := hints.get("user_host")) and (user := uh.partition("@")[0].strip()) not in ("", "-"):
            if not _bare(user):
                return SYSTEM
            who = _one(ix.account.get(_bare(user)))
            return Resolution(who, CONFIDENCE["user@host"], "user@host") if who else NONE
        if al := (hints.get("alias") or "").strip().lower():
            who = _one(ix.alias.get(al))
            return Resolution(who, CONFIDENCE["alias"], "alias") if who else NONE
        if d := _host(hints.get("device")):
            owners = ix.device.get(d)
            if owners and len(owners) > 1:  # a shared workstation names nobody, and the IP lease on it would name whoever last held the address
                return NONE
            if owners:
                return Resolution(next(iter(owners)), CONFIDENCE["device"], "device")
        if (ip := hints.get("ip")) and ts:
            owners = {_one(ix.device.get(_host(l["host"]))) for l in ix.leases if l["ip"] == ip and l["start"] <= ts <= l["end"]}
            if len(owners) == 1 and (who := next(iter(owners))):
                return Resolution(who, CONFIDENCE["ip+time"], "ip+time")
        return NONE
