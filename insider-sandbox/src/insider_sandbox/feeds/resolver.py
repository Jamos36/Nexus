"""IdentityResolver: which person a log's name for them belongs to, how sure that is, and by what route.

Routes, strongest first: account (a bare name, DOMAIN-qualified, or a UPN), badge number, user@host, mail or proxy alias, device (a workstation assigned to one person),
IP address at a time (a DHCP lease). A name the directory does not know resolves to no person; that event goes to ingest's unresolved lane.
Machine accounts (trailing $) and the system accounts never resolve: they are not people.
"""
from __future__ import annotations

from dataclasses import dataclass

CONFIDENCE = {"account": 1.0, "badge": 0.95, "user@host": 0.95, "alias": 0.9, "device": 0.7, "ip+time": 0.5}
_SYSTEM = {"system", "local service", "network service", "anonymous logon", "-", "", "none", "window manager", "dwm-1", "umfd-0"}


@dataclass(frozen=True)
class Resolution:
    person: str | None
    confidence: float
    method: str | None


NONE = Resolution(None, 0.0, None)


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


class IdentityResolver:
    def __init__(self, people: dict, leases: list[dict] | None = None):
        """`people`: HR records with id, account, and optionally email, aliases, badge, workstation_id, devices. `leases`: {ip, host, start, end} rows."""
        self._account, self._alias, self._badge, self._device = {}, {}, {}, {}
        for pid, p in people.items():
            for a in {p.get("account"), pid}:
                if a:
                    self._account.setdefault(_bare(a), pid)
            for a in [p.get("email"), *p.get("aliases", [])]:
                if a:
                    self._alias[a.strip().lower()] = pid
            if p.get("badge"):
                self._badge[str(p["badge"]).strip().lower()] = pid
            for d in [p.get("workstation_id"), *p.get("devices", [])]:
                if d:
                    self._device.setdefault(_host(d), pid)
        self._leases = sorted(leases or [], key=lambda x: x["start"])

    @classmethod
    def from_org(cls, org) -> "IdentityResolver":
        from ..orgsnapshot import OrgTimeline
        latest = OrgTimeline.coerce(org).latest
        return cls(latest.people, getattr(latest, "leases", []))

    def resolve(self, hints: dict, ts: str | None = None) -> Resolution:
        """The first route that names a known person. `hints` keys: account, badge, user_host, alias, device, ip.
        A record whose account is the system or a machine account is not a person's act, so the workstation it ran on does not name one."""
        if (raw := (hints.get("account") or "").strip()) and not _bare(raw) and raw not in ("-",):
            return NONE
        if (a := _bare(hints.get("account"))) and a in self._account:
            return Resolution(self._account[a], CONFIDENCE["account"], "account")
        if (b := str(hints.get("badge") or "").strip().lower()) and b in self._badge:
            return Resolution(self._badge[b], CONFIDENCE["badge"], "badge")
        if uh := hints.get("user_host"):
            user, _, host = uh.partition("@")
            if (u := _bare(user)) and u in self._account:
                return Resolution(self._account[u], CONFIDENCE["user@host"], "user@host")
        if (al := (hints.get("alias") or "").strip().lower()) and al in self._alias:
            return Resolution(self._alias[al], CONFIDENCE["alias"], "alias")
        if (d := _host(hints.get("device"))) and d in self._device:
            return Resolution(self._device[d], CONFIDENCE["device"], "device")
        if (ip := hints.get("ip")) and ts:
            for lease in self._leases:
                if lease["ip"] == ip and lease["start"] <= ts <= lease["end"] and _host(lease["host"]) in self._device:
                    return Resolution(self._device[_host(lease["host"])], CONFIDENCE["ip+time"], "ip+time")
        return NONE
