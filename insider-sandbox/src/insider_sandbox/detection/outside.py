"""What a defender can tell about a destination outside the company, from its domain alone.

The kind comes from the lists a security team keeps: the web proxy's site categories, the partner directory and the scenario's known
exfiltration sinks. It never comes from an event's `detail`, which holds the sending tool's own view and is not part of the monitored record.

Kinds, most to least worrying: competitor, media, personal-webmail, sink (cloud storage, paste or removable media), other (a domain no list knows),
partner (a customer agency, vendor or staffing partner the company works with).
"""
from __future__ import annotations

from ..chat import PARTNERS
from ..mail import OUTSIDE_KINDS
from ..webdata import SITES

INTERNAL = "internal"
PARTNER_KINDS = {"customer-agency", "vendor", "partner"}
_CATEGORY_KIND = {"news": "media", "competitor-recruiting": "competitor", "personal-webmail": "personal-webmail",
                  "cloud-storage": "sink", "paste": "sink"}
_SINK_KINDS = {"cloud-storage", "paste", "usb"}
# The sandbox's competitors never appear in a mail directory; their mail domains share the recruiting site's company name.
_COMPETITOR_MAIL = {"kestrel-aerodyne.example"}


def _static() -> dict[str, str]:
    out: dict[str, str] = {}
    for s in SITES:
        if s["category"] in _CATEGORY_KIND and "{company}" not in s["domain"]:
            out[s["domain"]] = _CATEGORY_KIND[s["category"]]
    for dom, kind in OUTSIDE_KINDS.items():
        out[dom] = "personal-webmail" if kind == "personal-webmail" else kind
    for p in PARTNERS.values():
        out[p["address"].split("@", 1)[1].lower()] = "partner"
    for dom in _COMPETITOR_MAIL:
        out[dom] = "competitor"
    return out


_STATIC = _static()


def kinds_for(scenario: dict) -> dict[str, str]:
    """Domain -> kind for one scenario: the shared lists plus its own exfiltration sinks."""
    out = dict(_STATIC)
    for s in scenario.get("environment", {}).get("exfil_sinks", []):
        out[s["domain"]] = "sink" if s["kind"] in _SINK_KINDS else s["kind"]
    return out


def kind_of(domain: str | None, table: dict[str, str], company_domain: str) -> str | None:
    """None for no domain, "internal" for the company's own, else the listed kind or "other"."""
    if not domain:
        return None
    d = domain.lower()
    if d == company_domain.lower() or d.endswith("." + company_domain.lower()):
        return INTERNAL
    return table.get(d, "other")


def event_domains(ev: dict) -> list[str]:
    """Every outside domain an event reaches, in no particular order: all mail recipients and all chat members count, since the tool's own `dest` names only one."""
    p = ev["payload"]
    addrs = list(p.get("external_recipients") or []) if ev["action"] == "mail.send" else [m for m in p.get("members") or [] if "@" in m]
    doms = [a.rsplit("@", 1)[-1].lower() for a in addrs]
    dest = ev["result"]["dest"]
    if dest["external"] and dest["domain"]:
        doms.append(dest["domain"].lower())
    return sorted(set(doms))


def event_kinds(ev: dict, table: dict[str, str], company_domain: str) -> set[str]:
    """Kinds of every outside destination of an event; empty when it stays inside."""
    return {k for d in event_domains(ev) if (k := kind_of(d, table, company_domain)) not in (None, INTERNAL)}
