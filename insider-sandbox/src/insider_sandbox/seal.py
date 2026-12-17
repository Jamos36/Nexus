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

# Everything that carries or copies a report: a message sent, composed, edited, deleted, discarded or read, a page opened or a form or file sent to a
# site, and the workstation's own lookups and connections to a protected host. A search names no recipient, and a share link or a mail rule is a
# standing channel, so neither is here.
SEALABLE_ACTIONS = frozenset({"mail.send", "mail.compose", "mail.discard_draft", "mail.read", "messaging.send",
                              "web.open_page", "web.fetch", "web.submit_form", "web.upload_file", "web.upload", "web.download",
                              "chat.post", "chat.reply_in_thread", "chat.share_file", "chat.start_dm", "chat.save_draft", "chat.discard_draft",
                              "chat.edit", "chat.delete", "chat.read", "chat.react", "messaging.inbox",
                              "endpoint.dns_query", "endpoint.net_connect"})
# A copy of a message read back shows its owner only the addresses the owner may see; the whole recipient list of the original send rides in these two
# fields, read by the seal decision and removed (`strip`) before any analyst surface shows the row.
SEAL_FIELDS = ("seal_to", "seal_external")
_ADDRESS_FIELDS = ("to", "cc", "bcc", "external_recipients", "members", "seal_to")


def strip(payload: dict) -> dict:
    return {k: v for k, v in payload.items() if k not in SEAL_FIELDS}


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
    for f in _ADDRESS_FIELDS + (("from",) if ev["action"] == "mail.read" else ()):
        v = p.get(f)
        out += [a.lower() for a in (v if isinstance(v, list) else [v]) if isinstance(a, str) and "@" in a]
    return sorted(set(out))


def _domains(ev: dict) -> list[str]:
    p, dest = ev["payload"], ev["result"]["dest"]
    out = [p[k].lower() for k in ("domain", "query_name", "dest_host") if isinstance(p.get(k), str) and p[k]]
    if dest.get("domain"):
        out.append(dest["domain"].lower())
    return sorted(set(out))


def match(ev: dict, recipients: list[dict], company_domain: str | None = None) -> list[str]:
    """Ids of the protected recipients an event reaches, or [] when the event is not a sealed disclosure.

    Sealed means: a sealable tool, at least one protected recipient reached, and no outside recipient that is not protected. An address is outside when
    the event lists it as external, when it is the one outside destination the tool names, or, in a chat (which lists no external recipients), when it
    is not on the company's domain; with no company domain known a chat address that is not protected counts as outside, so nothing is sealed by
    mistake. A company mailbox listed by local part counts only when the mail does not mark it external. A destination that repeats a protected
    address's own domain is the same recipient, not another one."""
    if ev["action"] not in SEALABLE_ACTIONS or not recipients:
        return []
    dest = ev["result"]["dest"]
    external = {a.lower() for f in ("external_recipients", "seal_external") for a in (ev["payload"].get(f) or []) if isinstance(a, str)}
    chat = ev["action"].startswith("chat.")
    dest_dom = (dest.get("domain") or "").lower() if dest.get("external") else None
    # A local part names a company mailbox only at the company's own domain. With no company domain known, only a mail the tool itself says stayed inside
    # counts, so ethics@news.example never matches by its local part.
    company_mailbox = (lambda dom: dom == company_domain.lower()) if company_domain else (lambda dom: not dest.get("external"))
    hit: set[str] = set()
    covered: set[str] = set()
    stray = False
    for addr in _addresses(ev):
        local, dom = addr.split("@", 1)
        ids = {r["id"] for r in recipients if addr in {a.lower() for a in r.get("addresses", [])} or _within(dom, r.get("domains", []))
               or (local in r.get("local_parts", []) and addr not in external and company_mailbox(dom))}
        if ids:
            hit |= ids
            covered.add(dom)
        elif addr in external or dom == dest_dom or (chat and (company_domain is None or dom != company_domain.lower())):
            stray = True
    for dom in _domains(ev):
        ids = {r["id"] for r in recipients if _within(dom, r.get("domains", []))}
        if ids:
            hit |= ids
        elif dom not in covered and dom == dest_dom:
            stray = True
    return [] if stray else sorted(hit)


def sealed_by(ev: dict, org=None) -> list[str]:
    """`match` under the protected-recipient policy in force when the event happened: `org` is an OrgSnapshot, an OrgTimeline (read at the event's
    time) or None for the sandbox default."""
    if org is None:
        return match(ev, default_recipients())
    snap = org.at(ev.get("ts") or ev["sim_ts"]) if hasattr(org, "at") else org
    return match(ev, snap.protected_recipients, snap.company_domain)


def is_sealed(ev: dict, org=None) -> bool:
    return bool(sealed_by(ev, org))


# Actions whose detail lists messages, spaces or mail hits from other conversations, which can be protected ones, so a detector never reads it.
_UNFILTERED_DETAIL = frozenset({"chat.search_messages", "chat.list_spaces", "mail.search"})


class _Row(dict):
    """An observed row that also answers `sim_ts`, the field plug-ins were written against, without holding it: the row serializes and validates as v1.1."""

    def __missing__(self, key):
        if key == "sim_ts":
            return self["ts"]
        raise KeyError(key)

    def get(self, key, default=None):
        return self[key] if key in self or key == "sim_ts" else default


class AnalystBus:
    """The bus as a detector sees it, and nothing else: the stream and lookups without sealed events, each event under the monitoring switches in force when
    it happened (metadata-only mode removes text from the raw rows too), and no subscription, store or findings handle. The run's own bus keeps the full
    rows for ground truth and replay."""

    def __init__(self, bus, lane: "SealedLane", org_source: Callable[[], object] | None = None):
        self._bus, self._lane, self._org = bus, lane, org_source

    @property
    def run_id(self):
        return self._bus.run_id

    @property
    def sim_dt(self):
        return self._bus.sim_dt

    def _snap(self, ev: dict):
        org = self._org() if self._org else None
        return org.at(ev["sim_ts"]) if hasattr(org, "at") else org

    def _visible(self, ev: dict, sealed: set[str]) -> dict | None:
        """The monitored observed view of a row, as every other analyst surface reads it: ground-truth rows, the truth object, sealed events and switched-off
        layers are gone, under the monitoring in force on its date. a plug-in written against the engine row can still look `sim_ts` up."""
        from .workplace import monitored_view
        if ev["event_id"] in sealed:
            return None
        snap = self._snap(ev)
        v = monitored_view(ev, snap.monitoring if snap is not None else {}, snap)
        return None if v is None else _Row(v)

    def stream(self, since_seq: int = 0) -> list[dict]:
        sealed = self._lane._ids()
        return [v for e in self._bus.stream(since_seq) if (v := self._visible(e, sealed)) is not None]

    def get(self, event_id: str) -> dict | None:
        e = self._bus.get(event_id)
        return None if e is None else self._visible(e, self._lane._ids())

    def detail(self, ref: str) -> dict:
        """The detail of a visible event, with text only where content is monitored. A search or listing reports other people's conversations, which may be
        protected ones whose own events are sealed, so those details are withheld whole."""
        from .workplace import monitored_detail
        raw = self._bus.get(ref.removeprefix("event:"))
        if raw is None or self._visible(raw, self._lane._ids()) is None:
            raise KeyError(ref)
        if raw["action"] in _UNFILTERED_DETAIL:
            return {}
        snap = self._snap(raw)
        return monitored_detail(self._bus.detail(ref), snap.monitoring if snap is not None else {})


class AnalystFindings:
    """What a detector may do with findings: write one. Reading them, and the store's own bus and tables, stay out of reach."""

    def __init__(self, findings):
        self._findings = findings

    def write(self, **kw):
        return self._findings.write(**kw)


class SealedAccessDenied(PermissionError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class SealedLane:
    """Sealed events and the log of who asked for them, kept in the run's store.

    The lane holds a copy of the event; the sandbox's own event table keeps its ground-truth row for evaluation and replay, but nothing an analyst reads
    (rules, profiles, findings, analytics) sees the event: `monitored_view` drops it and detectors read the bus through `AnalystBus`.

    `org_source` is a callable returning the run's own organisation (an OrgSnapshot or OrgTimeline). Roles come from it and never from the caller, so a
    caller cannot grant itself counsel by passing its own roster."""

    def __init__(self, store, org_source: Callable[[], object], clock: Callable[[], str] = _now):
        self.store, self.org_source, self.clock = store, org_source, clock

    def _snapshot(self):
        org = self.org_source()
        return org.latest if hasattr(org, "latest") else org

    # ---- intake ---------------------------------------------------------------------------------------
    def intake(self, ev: dict, recipient_ids: list[str]) -> None:
        self.store.put("insert or ignore into sealed_events(event_id, ts, recipients, json) values(?,?,?,?)",
                       (ev["event_id"], ev.get("ts") or ev["sim_ts"], json.dumps(recipient_ids), json.dumps(ev)))

    def attach(self, bus) -> None:
        """Seal every event the bus publishes from now on, under the policy in force at the event's time."""
        def on_event(ev: dict) -> None:
            if ev["service"] != "behavior" and (ids := sealed_by(ev, self.org_source())):
                self.intake(ev, ids)
        bus.subscribe(on_event)

    def backfill(self, events: Iterable[dict]) -> None:
        """Seal events a forked run copied in without publishing them."""
        for ev in events:
            if ev["service"] != "behavior" and (ids := sealed_by(ev, self.org_source())):
                self.intake(ev, ids)

    # ---- what anyone may read: how many ------------------------------------------------------------------------
    def count(self) -> int:
        return self.store.rows("select count(*) from sealed_events")[0][0]

    def _ids(self) -> set[str]:
        """Membership for the code that must exclude sealed events. Which events are sealed is counsel's to list (`ids`), so this is not public."""
        return {r[0] for r in self.store.rows("select event_id from sealed_events")}

    # ---- counsel access -------------------------------------------------------------------------------
    def _log(self, who: str, role: str | None, action: str, event_id: str | None, purpose: str, granted: bool, why: str) -> None:
        self.store.put("insert into seal_access_log(ts, who, role, action, event_id, purpose, granted, reason) values(?,?,?,?,?,?,?,?)",
                       (self.clock(), who, role, action, event_id, purpose, int(granted), why))

    def _authorize(self, who: str, action: str, event_id: str | None, purpose: str) -> str:
        snap = self._snapshot()
        role = snap.person(who).get("role_id")
        if role not in snap.counsel_roles:
            self._log(who, role, action, event_id, purpose, False, "not a counsel role")
            raise SealedAccessDenied(f"{who} is not a counsel role; the attempt is logged")
        if not purpose or not purpose.strip():
            self._log(who, role, action, event_id, purpose or "", False, "no purpose given")
            raise SealedAccessDenied("opening a sealed event needs a recorded purpose; the attempt is logged")
        return role

    def open(self, who: str, event_id: str, purpose: str) -> dict:
        role = self._authorize(who, "open", event_id, purpose)
        rows = self.store.rows("select json from sealed_events where event_id=?", (event_id,))
        if not rows:
            self._log(who, role, "open", event_id, purpose, False, "no such sealed event")
            raise KeyError(event_id)
        self._log(who, role, "open", event_id, purpose, True, "")
        return json.loads(rows[0][0])

    def ids(self, who: str, purpose: str) -> list[str]:
        """Which events are sealed is itself something a reprisal could use, so listing them is an access."""
        role = self._authorize(who, "list", None, purpose)
        self._log(who, role, "list", None, purpose, True, "")
        return [r[0] for r in self.store.rows("select event_id from sealed_events order by ts, event_id")]

    def access_log(self, who: str, purpose: str) -> list[dict]:
        """The log names sealed event ids, so reading it is counsel's too, and the read is itself logged."""
        role = self._authorize(who, "audit", None, purpose)
        cols = ("ts", "who", "role", "action", "event_id", "purpose", "granted", "reason")
        rows = self.store.rows("select ts, who, role, action, event_id, purpose, granted, reason from seal_access_log order by n")
        self._log(who, role, "audit", None, purpose, True, "")
        return [{**dict(zip(cols, r)), "granted": bool(r[6])} for r in rows]
