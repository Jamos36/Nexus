"""The sealed lane: disclosures to a protected recipient are held apart and never scored.

A contractor employee who reports to one of the seven recipients named in 41 U.S.C. 4712(a)(2) (and, for defense, NASA and Coast Guard work, 10 U.S.C. 4701)
is protected from reprisal. A monitoring system that scored that report would build the file for the reprisal, so the report is routed here instead:
`monitored_view` returns None for a sealed event, which is the one door the rules, the profiler, the MOLE features and the behavior analytics read
through, so a sealed event feeds no rule, no profile score and no finding. Only a counsel role can open one, and every attempt is logged, refusals included.

The seven recipients: a member or committee of Congress, an inspector general, the Government Accountability Office, an agency contract oversight official,
the Justice Department or law enforcement, a court or grand jury, and company staff who handle misconduct. News media are not on the list: a leak to a
news tip line is scored like any other leak. Intelligence-community contractors fall under 50 U.S.C. 3234, a separate statute; this module covers the list above.

A mail or web action is sealed when it reaches a protected recipient and no outside recipient that is not protected. A copy to a reporter on the same
mail keeps the whole event in the scored stream. Tools that are not a report keep counting even when aimed at a protected address: an inbox rule that
forwards all mail, or a storage link shared with it, is a standing channel and not a disclosure.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Callable, Iterable

CATEGORIES = {
    "congress": {"name": "Member or committee of Congress", "basis": "41 U.S.C. 4712(a)(2)(A); 10 U.S.C. 4701(a)(2)(A)"},
    "inspector-general": {"name": "Inspector general", "basis": "41 U.S.C. 4712(a)(2)(B); 10 U.S.C. 4701(a)(2)(B)"},
    "gao": {"name": "Government Accountability Office", "basis": "41 U.S.C. 4712(a)(2)(C); 10 U.S.C. 4701(a)(2)(C)"},
    "contract-oversight": {"name": "Agency contract oversight official", "basis": "41 U.S.C. 4712(a)(2)(D); 10 U.S.C. 4701(a)(2)(D)"},
    "law-enforcement": {"name": "Justice Department or law enforcement", "basis": "41 U.S.C. 4712(a)(2)(E); 10 U.S.C. 4701(a)(2)(E)"},
    "court": {"name": "Court or grand jury", "basis": "41 U.S.C. 4712(a)(2)(F); 10 U.S.C. 4701(a)(2)(F)"},
    "misconduct-staff": {"name": "Company staff who handle misconduct", "basis": "41 U.S.C. 4712(a)(2)(G); 10 U.S.C. 4701(a)(2)(G)"},
}

# Tools that carry a report: a message sent, a page opened or a form or file sent to a site. A search names no recipient, and a share link or a mail rule
# is a standing channel, so neither is here.
SEALABLE_ACTIONS = frozenset({"mail.send", "web.open_page", "web.fetch", "web.submit_form", "web.upload_file", "web.upload", "web.download",
                              "chat.post", "chat.reply_in_thread", "chat.share_file", "chat.start_dm"})
_ADDRESS_FIELDS = ("to", "cc", "bcc", "external_recipients", "members")


def default_recipients() -> list[dict]:
    """The seven recipients as the sandbox's fictional directory lists them; recorded data replaces these with the real domains and addresses.
    `local_parts` match company mailboxes (an ethics office) that the sandbox's own domain hosts."""
    def r(cat, *, domains=(), local_parts=()):
        return {"id": cat, "category": cat, "name": CATEGORIES[cat]["name"], "basis": CATEGORIES[cat]["basis"], "domains": list(domains),
                "addresses": [], "local_parts": list(local_parts)}
    return [r("congress", domains=["oversight.congress.example"]),
            r("inspector-general", domains=["oig-hotline.example", "oig.example"]),
            r("gao", domains=["fraudnet.gao.example"]),
            r("contract-oversight", domains=["contracting-oversight.example"]),
            r("law-enforcement", domains=["tips.justice.example", "tips.fbi.example"]),
            r("court", domains=["filings.uscourts.example"]),
            r("misconduct-staff", local_parts=["ethics", "ombudsman", "compliance-hotline"])]


def _within(domain: str, suffixes: Iterable[str]) -> bool:
    d = domain.lower()
    return any(d == s.lower() or d.endswith("." + s.lower()) for s in suffixes)


def _addresses(ev: dict) -> list[str]:
    p = ev["payload"]
    out: list[str] = []
    for f in _ADDRESS_FIELDS:
        v = p.get(f)
        out += [a.lower() for a in (v if isinstance(v, list) else [v]) if isinstance(a, str) and "@" in a]
    if isinstance(p.get("to"), str) and "@" in p["to"]:
        out.append(p["to"].lower())
    return sorted(set(out))


def _domains(ev: dict) -> list[str]:
    p, dest = ev["payload"], ev["result"]["dest"]
    out = [p["domain"].lower()] if isinstance(p.get("domain"), str) and p["domain"] else []
    if dest.get("domain"):
        out.append(dest["domain"].lower())
    return sorted(set(out))


def match(ev: dict, recipients: list[dict]) -> list[str]:
    """Ids of the protected recipients an event reaches, or [] when the event is not a sealed disclosure.

    Sealed means: a sealable tool, at least one protected recipient reached, and no outside recipient that is not protected. A company mailbox listed by
    local part counts only when the mail does not mark it external."""
    if ev["action"] not in SEALABLE_ACTIONS or not recipients:
        return []
    p = ev["payload"]
    external = {a.lower() for a in (p.get("external_recipients") or []) if isinstance(a, str)}
    hit: set[str] = set()
    stray = False
    for addr in _addresses(ev):
        dom = addr.rsplit("@", 1)[1]
        ids = {r["id"] for r in recipients if addr in {a.lower() for a in r.get("addresses", [])} or _within(dom, r.get("domains", []))
               or (addr not in external and addr.split("@", 1)[0] in r.get("local_parts", []))}
        if ids:
            hit |= ids
        elif addr in external:
            stray = True
    for dom in _domains(ev):
        ids = {r["id"] for r in recipients if _within(dom, r.get("domains", []))}
        if ids:
            hit |= ids
        elif ev["result"]["dest"].get("external") and dom == (ev["result"]["dest"].get("domain") or "").lower():
            stray = True
    return [] if stray else sorted(hit)


def is_sealed(ev: dict, recipients: list[dict] | None = None) -> bool:
    return bool(match(ev, default_recipients() if recipients is None else recipients))


class SealedAccessDenied(PermissionError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class SealedLane:
    """Sealed events and the log of who asked for them, kept in the run's store.

    The lane holds a copy of the event; the sandbox's own event table keeps its ground-truth row for evaluation and replay, but nothing an analyst reads
    (rules, profiles, findings, analytics) sees the event, because `monitored_view` drops it."""

    def __init__(self, store, clock: Callable[[], str] = _now):
        self.store, self.clock = store, clock

    # ---- intake ---------------------------------------------------------------------------------------
    def intake(self, ev: dict, recipient_ids: list[str]) -> None:
        self.store.put("insert or ignore into sealed_events(event_id, ts, recipients, json) values(?,?,?,?)",
                       (ev["event_id"], ev.get("ts") or ev["sim_ts"], json.dumps(recipient_ids), json.dumps(ev)))

    def attach(self, bus, recipients_at: Callable[[str], list[dict]]) -> None:
        """Seal every event the bus publishes from now on. `recipients_at(ts)` is the protected list in force at an event's time."""
        def on_event(ev: dict) -> None:
            if ev["service"] == "behavior":
                return
            ids = match(ev, recipients_at(ev["sim_ts"]))
            if ids:
                self.intake(ev, ids)
        bus.subscribe(on_event)

    def backfill(self, events: Iterable[dict], recipients_at: Callable[[str], list[dict]]) -> None:
        """Seal events a forked run copied in without publishing them."""
        for ev in events:
            ids = [] if ev["service"] == "behavior" else match(ev, recipients_at(ev["sim_ts"]))
            if ids:
                self.intake(ev, ids)

    # ---- counts anyone may read -----------------------------------------------------------------------
    def count(self) -> int:
        return self.store.rows("select count(*) from sealed_events")[0][0]

    # ---- counsel access -------------------------------------------------------------------------------
    def _log(self, who: str, role: str | None, action: str, event_id: str | None, purpose: str, granted: bool, why: str) -> None:
        self.store.put("insert into seal_access_log(ts, who, role, action, event_id, purpose, granted, reason) values(?,?,?,?,?,?,?,?)",
                       (self.clock(), who, role, action, event_id, purpose, int(granted), why))

    def _authorize(self, org, who: str, action: str, event_id: str | None, purpose: str) -> None:
        role = org.person(who).get("role_id")
        if role not in org.counsel_roles:
            self._log(who, role, action, event_id, purpose, False, "not a counsel role")
            raise SealedAccessDenied(f"{who} is not a counsel role; the attempt is logged")
        if not purpose or not purpose.strip():
            self._log(who, role, action, event_id, purpose or "", False, "no purpose given")
            raise SealedAccessDenied("opening a sealed event needs a recorded purpose; the attempt is logged")

    def open(self, org, who: str, event_id: str, purpose: str) -> dict:
        self._authorize(org, who, "open", event_id, purpose)
        rows = self.store.rows("select json from sealed_events where event_id=?", (event_id,))
        role = org.person(who).get("role_id")
        if not rows:
            self._log(who, role, "open", event_id, purpose, False, "no such sealed event")
            raise KeyError(event_id)
        self._log(who, role, "open", event_id, purpose, True, "")
        return json.loads(rows[0][0])

    def ids(self, org, who: str, purpose: str) -> list[str]:
        """Which events are sealed is itself something a reprisal could use, so listing them is an access."""
        self._authorize(org, who, "list", None, purpose)
        self._log(who, org.person(who).get("role_id"), "list", None, purpose, True, "")
        return [r[0] for r in self.store.rows("select event_id from sealed_events order by ts, event_id")]

    def access_log(self) -> list[dict]:
        cols = ("ts", "who", "role", "action", "event_id", "purpose", "granted", "reason")
        rows = self.store.rows("select ts, who, role, action, event_id, purpose, granted, reason from seal_access_log order by n")
        return [{**dict(zip(cols, r)), "granted": bool(r[6])} for r in rows]
