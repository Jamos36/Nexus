"""What a defender can tell about a destination outside the company, from its domain alone.

The kind comes from the lists a security team keeps: the web proxy's site categories, the partner directory and the scenario's known
exfiltration sinks. It never comes from an event's `detail`, which holds the sending tool's own view and is not part of the monitored record.

Kinds, most to least worrying: competitor, media, personal-webmail, sink (cloud storage, paste or removable media), other (a domain no list knows),
partner (a customer agency, vendor or staffing partner the company works with), hotline (an inspector general's fraud hotline).

Mail or a web form to a hotline is a report the law protects (a contractor employee's disclosure to an inspector general, 41 U.S.C. 4712), not a
place data leaks to: `event_kinds` and `exit_domains` leave the hotline out for those two tools. Anything else aimed there, such as an inbox rule
that forwards all mail or a shared storage link, still counts as leaving.
"""
from __future__ import annotations

from ..chat import PARTNERS
from ..endpoint import send_host
from ..mail import OUTSIDE_KINDS
from ..webdata import SITES

INTERNAL = "internal"
PARTNER_KINDS = {"customer-agency", "vendor", "partner"}
HOTLINE = "hotline"
REPORT_TOOLS = ("mail.send", "web.submit_form")
_CATEGORY_KIND = {"news": "media", "competitor-recruiting": "competitor", "personal-webmail": "personal-webmail",
                  "cloud-storage": "sink", "paste": "sink", "oversight-hotline": HOTLINE}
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


def kinds_for(org) -> dict[str, str]:
    """Domain -> kind for one organisation: the shared lists plus the exfiltration sinks its OrgSnapshot names."""
    out = dict(_STATIC)
    for s in org.domains.get("exfil_sinks", []):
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


def cloud_domains(org) -> set[str]:
    """Domains the lists call cloud storage, of the sinks: an upload there is T1567.002, to a paste site or another sink T1567."""
    return ({s["domain"] for s in SITES if s["category"] == "cloud-storage" and "{company}" not in s["domain"]}
            | {s["domain"] for s in org.domains.get("exfil_sinks", []) if s["kind"] == "cloud-storage"})


def event_domains(ev: dict) -> list[str]:
    """Every outside domain an event reaches, in no particular order: all mail recipients and all chat members count, since the tool's own `dest` names only one.
    An endpoint sensor row reaches the host it sends a body to (`endpoint.send_host`); its `result.dest` stays empty."""
    if ev["action"].startswith("endpoint."):
        host = send_host(ev)
        return [host] if host else []
    p = ev["payload"]
    addrs = list(p.get("external_recipients") or []) if ev["action"] == "mail.send" else [m for m in p.get("members") or [] if "@" in m]
    doms = [a.rsplit("@", 1)[-1].lower() for a in addrs]
    dest = ev["result"]["dest"]
    if dest["external"] and dest["domain"]:
        doms.append(dest["domain"].lower())
    return sorted(set(doms))


def protected_report(ev: dict, table: dict[str, str], company_domain: str) -> bool:
    """Mail or a web form that reaches a hotline and no other outside destination."""
    kinds = {kind_of(d, table, company_domain) for d in event_domains(ev)} - {None, INTERNAL}
    return ev["action"] in REPORT_TOOLS and kinds == {HOTLINE}


def exit_domains(ev: dict, table: dict[str, str], company_domain: str) -> list[str]:
    """`event_domains` without a hotline reached by mail or a web form. A copy to anyone else on the same mail still counts."""
    doms = event_domains(ev)
    if ev["action"] not in REPORT_TOOLS:
        return doms
    return [d for d in doms if kind_of(d, table, company_domain) != HOTLINE]


def event_kinds(ev: dict, table: dict[str, str], company_domain: str) -> set[str]:
    """Kinds of every outside destination of an event that data can leave through; empty when it stays inside or is only a hotline report."""
    return {k for d in exit_domains(ev, table, company_domain) if (k := kind_of(d, table, company_domain)) not in (None, INTERNAL)}
