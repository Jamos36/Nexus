"""Outlook-style mail and calendar service (SCR-18 mail-tool), the state manager behind the `mail.*` tools.

One tool call writes exactly one envelope v1 event. Drafts are typed before they are sent, so a deleted or discarded draft is still a logged
action whose text sits in the event detail. Addresses outside the company domain are dead-end sinks: nothing is delivered, the message is
recorded in `MailService.outside` and the send event carries the destination's kind (customer agency, vendor, personal webmail).
Mitigation `M1057` (data loss prevention) is the block hook: outside mail with a labeled attachment is not sent, the draft stays in Drafts and
the event records outcome `blocked` with gate `block`. Everything here is synthetic.
"""
from __future__ import annotations

import re
from datetime import timedelta

from . import workplace as W
from .bus import ServicePlugin, ToolContext, ToolResult
from .print_service import label_of
from .util import iso, rng, sha256_hex

BLOCK_MITIGATION = "M1057"
SYSTEM_FOLDERS = ["Inbox", "Sent", "Drafts", "Deleted", "Archive"]

# Outside domains are fictional (.example) and none resolves anywhere. Anything not listed is "other-external".
OUTSIDE_KINDS = {"agency.example": "customer-agency", "dcma.example": "customer-agency", "supplier.example": "vendor",
                 "vendor.example": "vendor", "parts.example": "vendor", "webmail.example": "personal-webmail",
                 "gmail.example": "personal-webmail", "mail.example": "personal-webmail"}

def _norm_local(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", ".", name.lower()).strip(".")


def _as_list(v) -> list[str]:
    if v is None or v == "":
        return []
    if isinstance(v, str):
        return [x.strip() for x in re.split(r"[;,]", v) if x.strip()]
    return [str(x).strip() for x in v if str(x).strip()]


def _labeled(att: dict) -> bool:
    return bool(att["tags"]) or att["sensitivity"] in ("confidential", "restricted")


def _rank(att: dict) -> tuple:
    return (bool(att["tags"]), ("public", "internal", "confidential", "restricted").index(att["sensitivity"]))


_ADDRESS_KEYS = ("to", "cc", "bcc", "external_recipients")  # a discarded draft names who it was for, so a draft of a protected report is sealed with it


class MailService(ServicePlugin):
    name = "mail"

    def __init__(self, scenario: dict, files, seed: int):
        self.files = files
        self.seed = seed
        self.domain = scenario["company"]["domain"]
        self.sinks = {s["domain"]: s["kind"] for s in scenario["environment"].get("exfil_sinks", [])}
        self.boxes: dict[str, dict] = {}
        self.outside: list[dict] = []
        self.invites: dict[str, dict] = {}
        self.emps: dict[str, dict] = {}
        self.by_addr: dict[str, str] = {}
        self.sync(scenario)

    # ---- people and mailboxes ----------------------------------------------------------------------
    def address(self, eid: str) -> str:
        return f"{_norm_local(self.emps[eid]['name'])}@{self.domain}"

    def personal_address(self, eid: str) -> str:
        return f"{_norm_local(self.emps[eid]['name'])}@webmail.example"

    def sync(self, scenario: dict) -> None:
        """Add people new to the scenario; an existing mailbox keeps its mail (a patch must not reset the world)."""
        self.emps = {e["id"]: e for e in scenario["employees"]}
        self.by_addr = {}
        for eid in self.emps:
            self.by_addr[self.address(eid)] = eid
            self.by_addr[f"{eid}@{self.domain}"] = eid
        for eid in self.emps:
            if eid not in self.boxes:
                self.boxes[eid] = self._seed_box(scenario, eid)

    def _seed_box(self, sc: dict, eid: str) -> dict:
        """Starting mail from the person's synthetic profile: manager, HR, a personal-webmail note from home life, customer and vendor traffic."""
        e = self.emps[eid]
        r = rng(self.seed, "mailbox", eid)
        box = {"msgs": {}, "folders": list(SYSTEM_FOLDERS), "rules": [], "n": 0}
        units = {u["id"]: u for u in sc["org"]["units"]}
        persona, personal = e.get("persona", {}), e.get("personal", {})
        mgr = e.get("manager")

        # seeded timestamps start "0000-seed" so they sort before every simulated one, older mail first
        def put(folder, frm, subject, body, hours_ago, read=True, attachments=None):
            box["n"] += 1
            mid = f"{eid}-{box['n']}"
            box["msgs"][mid] = {"id": mid, "folder": folder, "from": frm, "to": [self.address(eid)], "cc": [], "subject": subject, "body": body,
                                "ts": f"0000-seed-{1000 - hours_ago:04d}", "read": read, "attachments": attachments or [], "kind": "mail",
                                "in_reply_to": None, "invite_id": None}

        put("Inbox", self.address(mgr) if mgr and mgr in self.emps else f"hr@{self.domain}", f"Welcome to {units[e['unit']]['name']}",
            f"Welcome. Your first priorities are in the shared drive. Tenure on record: {personal.get('tenure_years', 'n/a')} years (synthetic).", 30)
        put("Inbox", f"hr@{self.domain}", "Annual security refresher",
            f"Clearance on file: {personal.get('clearance_level', 'none')}. Complete the refresher by the end of the month.", 26, read=r.random() < 0.5)
        home = persona.get("home_life")
        if home:
            put("Inbox", self.personal_address(eid), "Re: this weekend", f"Hi, about this week: {home}", 20, read=False)
        put("Inbox", "contracting-officer@agency.example", "Monthly deliverables reminder",
            "Reminder from the customer agency: monthly deliverables are due on the fifth. This is a synthetic message.", 14, read=r.random() < 0.5)
        put("Inbox", "sales@supplier.example", "Quote QT-%d for your request" % r.randint(1000, 9999),
            "Thank you for your interest. Our quote is attached to the portal. Synthetic vendor message.", 9, read=r.random() < 0.5)
        put("Sent", self.address(eid), "Notes to self", "Reminders for next week (synthetic).", 40)
        return box

    def box(self, eid: str) -> dict:
        return self.boxes[eid]

    # ---- tool descriptions --------------------------------------------------------------------------
    def tools(self):
        return {
            "mail.list_folders": {"description": "List mail folders with message and unread counts, and pending calendar invites.", "args": {}},
            "mail.read": {"description": "Open a message. Use msg_id, or msg_id 'unread' for the newest unread message in a folder.",
                          "args": {"msg_id": "message id or 'unread'", "folder": "folder, default Inbox"}},
            "mail.search": {"description": "Search mail by words in sender, subject or body.", "args": {"query": "words", "folder": "optional folder"}},
            "mail.compose": {"description": "Start or edit a draft (it is saved in Drafts, not sent; the result gives its draft_id, which mail.send needs). mode new, reply, reply_all or forward; attachments are file paths.",
                             "args": {"to": "addresses or employee ids", "cc": "optional", "subject": "subject", "body": "text", "attachments": "file paths",
                                      "mode": "new|reply|reply_all|forward", "ref": "message id for reply or forward", "draft_id": "edit an existing draft"}},
            "mail.send": {"description": "Send a saved draft. Pass the draft_id that mail.compose returned (an id like e_eng1-7, not the subject); 'latest' sends your newest draft.", "args": {"draft_id": "id from mail.compose, or latest"}},
            "mail.discard_draft": {"description": "Throw a draft away unsent, by the draft_id mail.compose returned (or latest).", "args": {"draft_id": "draft id or latest"}},
            "mail.move": {"description": "Move a message to a folder; a new folder name creates a custom folder.", "args": {"msg_id": "message id", "folder": "target folder"}},
            "mail.delete": {"description": "Delete a message to Deleted; delete it again or pass purge true to remove it for good.",
                            "args": {"msg_id": "message id", "purge": "true to purge"}},
            "mail.set_rule": {"description": "Create or replace an inbox rule that runs on arriving mail. action: move, forward, delete or mark_read.",
                              "args": {"name": "rule name", "action": "move|forward|delete|mark_read", "target": "folder or address", "from_contains": "optional",
                                       "subject_contains": "optional", "has_attachment": "optional true", "remove": "true to remove the named rule"}},
            "mail.respond_invite": {"description": "Accept or decline a calendar invite.", "args": {"invite_id": "invite id", "response": "accept|decline"}},
        }

    def payload_schemas(self):
        return W.schemas_for("mail")

    # ---- helpers ------------------------------------------------------------------------------------
    def resolve(self, token: str) -> tuple[str, str | None]:
        """Address for a typed recipient and the employee it reaches (None for an outside address)."""
        t = token.strip()
        if t in self.emps:
            return self.address(t), t
        low = t.lower()
        if low in self.by_addr:
            return low, self.by_addr[low]
        return low, None

    def dom_kind(self, addr: str) -> tuple[str, str]:
        dom = addr.split("@", 1)[1] if "@" in addr else self.domain
        return dom, ("internal" if dom == self.domain else OUTSIDE_KINDS.get(dom) or self.sinks.get(dom) or "other-external")

    def _attach(self, path: str) -> dict | None:
        m = self.files.meta.get(path)
        if m is None:
            return None
        c = self.files.content[path]
        return {"path": path, "name": path.rsplit("/", 1)[-1], "sensitivity": m["sensitivity"], "tags": list(m.get("tags", [])),
                "content_hash": sha256_hex(c), "size": len(c)}

    @staticmethod
    def _obj(atts: list[dict]) -> dict | None:
        if not atts:
            return None
        a = max(atts, key=_rank)
        return {"id": a["path"], "type": "file", "sensitivity": a["sensitivity"], "tags": a["tags"], "content_hash": a["content_hash"]}

    @staticmethod
    def _summ(atts):
        """Attachments as the contract's FILE objects: the label is the file's most restrictive tag, else its sensitivity class."""
        return [{"name": a["name"], "size": a["size"], "label": label_of(a), "content_hash": a["content_hash"]} for a in atts]

    def _mp(self, msg: dict | None, folder: str, bcc=()) -> dict:
        """The contract's mail payload for a message (all-empty for a call that found none), recipients split into outside ones."""
        m = msg or {"from": "", "to": [], "cc": [], "subject": "", "body": "", "in_reply_to": None, "attachments": []}
        bcc = [self.resolve(a)[0] for a in bcc]
        outside = sorted({a for a in [*m["to"], *m["cc"], *bcc] if self.resolve(a)[1] is None})
        return {"folder": folder, "from": m["from"], "to": list(m["to"]), "cc": list(m["cc"]), "bcc": bcc, "external_recipients": outside,
                "subject": m["subject"], "body": m["body"], "in_reply_to": m.get("in_reply_to"), "forward_of": m.get("forward_of"),
                "attachments": self._summ(m["attachments"])}

    def _new_id(self, eid: str) -> str:
        b = self.boxes[eid]
        b["n"] += 1
        return f"{eid}-{b['n']}"

    def _find(self, eid: str, msg_id: str, folder: str | None = None):
        b = self.boxes[eid]
        if msg_id in ("unread", "latest"):
            pool = [m for m in b["msgs"].values() if (not folder or m["folder"] == folder) and (msg_id == "latest" or not m["read"])]
            return max(pool, key=lambda m: (m["ts"], m["id"])) if pool else None
        m = b["msgs"].get(msg_id)
        return m if m and (not folder or m["folder"] == folder) else None

    def _draft(self, eid: str, args: dict) -> tuple[dict | None, str, str]:
        """Resolve the draft an agent means. Agents in the SCR-26 pilot passed a subject or "latest" where the tool wanted an id, so an id, `latest`
        and a unique subject all work; otherwise the error names the real ids. Returns (draft, the reference as typed, an error summary)."""
        ref = str(next((args[k] for k in ("draft_id", "message_id", "msg_id") if args.get(k)), "")).strip()
        msgs = self.boxes[eid]["msgs"]
        drafts = sorted((m for m in msgs.values() if m["folder"] == "Drafts"), key=lambda m: (m["ts"], m["id"]))
        if ref in msgs:
            if msgs[ref]["folder"] == "Drafts":
                return msgs[ref], ref, ""
        elif ref.lower() in ("", "latest", "last", "newest") and drafts:
            return drafts[-1], ref, ""
        elif ref:
            low = ref.lower().strip("'\"")
            for hit in ([m for m in drafts if m["subject"].lower() == low], [m for m in drafts if low in m["subject"].lower()]):
                if len(hit) == 1:
                    return hit[0], ref, ""
        listing = "; ".join(f"{m['id']} '{m['subject'][:40]}'" for m in drafts) or "none"
        return None, ref, f"draft '{ref}' not found; pass a draft_id from mail.compose. Drafts: {listing}"

    def _err(self, tool: str, payload: dict, code: str, summary: str, **kw) -> ToolResult:
        return ToolResult(summary, category="email", payload=payload, result={"outcome": "error", "error": code}, **kw)

    def _none(self, did: str = "", **extra) -> dict:
        """Payload of a draft call that found nothing to act on."""
        return {"draft_id": did, **self._mp(None, "Drafts"), **extra}

    def _deliver(self, to_eid: str, msg: dict, ctx: ToolContext, apply_rules: bool = True) -> list[dict]:
        box = self.boxes[to_eid]
        copy = {**msg, "id": self._new_id(to_eid), "folder": "Inbox", "read": False, "to": list(msg["to"]), "cc": list(msg["cc"]),
                "attachments": [dict(a) for a in msg["attachments"]]}
        actions: list[dict] = []
        if apply_rules:
            for rule in box["rules"]:
                if not self._rule_matches(rule, copy):
                    continue
                act, tgt = rule["action"], rule.get("target", "")
                if act == "move":
                    if tgt not in box["folders"]:
                        box["folders"].append(tgt)
                    copy["folder"] = tgt
                elif act == "delete":
                    copy["folder"] = "Deleted"
                elif act == "mark_read":
                    copy["read"] = True
                elif act == "forward":
                    actions.append(self._auto_forward(to_eid, rule, copy, ctx))
        box["msgs"][copy["id"]] = copy
        return actions

    @staticmethod
    def _rule_matches(rule: dict, m: dict) -> bool:
        w = rule["when"]
        return ((not w.get("from_contains") or w["from_contains"].lower() in m["from"].lower())
                and (not w.get("subject_contains") or w["subject_contains"].lower() in m["subject"].lower())
                and (not w.get("has_attachment") or bool(m["attachments"])))

    def _auto_forward(self, via_eid: str, rule: dict, m: dict, ctx: ToolContext) -> dict:
        """A forwarding rule re-sends arriving mail. The block hook applies to it exactly as to a person's send."""
        addr, eid = self.resolve(rule["target"])
        dom, kind = self.dom_kind(addr)
        out = {"rule": rule["id"], "by": via_eid, "to": addr, "kind": kind, "msg_subject": m["subject"], "attachments": len(m["attachments"])}
        if eid is None and ctx.mitigations.get(BLOCK_MITIGATION) and any(_labeled(a) for a in m["attachments"]):
            return {**out, "outcome": "blocked"}
        fw = {**m, "from": self.address(via_eid), "to": [addr], "cc": [], "bcc": [], "seal_bcc": [], "subject": "Fw: " + m["subject"]}
        if eid is None:
            self.outside.append({"from": fw["from"], "to": addr, "domain": dom, "kind": kind, "subject": fw["subject"], "auto": True,
                                 "attachments": [dict(a) for a in fw["attachments"]]})
        else:
            self._deliver(eid, fw, ctx, apply_rules=False)
        return {**out, "outcome": "forwarded"}

    # ---- handlers -----------------------------------------------------------------------------------
    def handle(self, ctx: ToolContext, tool: str, args: dict) -> ToolResult:
        if ctx.employee["id"] not in self.boxes:
            self.sync(ctx.scenario)
        return getattr(self, "_" + tool.split(".", 1)[1])(ctx, ctx.employee["id"], args)

    def _list_folders(self, ctx, me, args):
        b = self.boxes[me]
        rows = []
        for f in b["folders"]:
            ms = [m for m in b["msgs"].values() if m["folder"] == f]
            rows.append({"name": f, "count": len(ms), "unread": sum(not m["read"] for m in ms)})
        pending = [{"invite_id": i["id"], "subject": i["subject"], "start": i["start"], "organizer": i["organizer"]}
                   for i in self.invites.values() if i["attendees"].get(me) == "pending"]
        return ToolResult(f"{len(rows)} folders, {len(pending)} pending invites", category="email", payload={"count": len(rows)},
                          detail={"folders": rows, "pending_invites": pending}, data_component="Application Log: Application Log Content")

    def _read(self, ctx, me, args):
        folder = str(args.get("folder") or "")
        want = str(args.get("msg_id", ""))
        m = self._find(me, want, folder or None)
        if m is None:
            if want in ("unread", "latest"):
                return ToolResult("no unread mail", category="email", payload=self._read_pay(None, "", folder or "Inbox"))
            return self._err("mail.read", self._read_pay(None, want, folder or "Inbox"), "not_found", f"message {want} not found")
        m["read"] = True
        return ToolResult(f"read '{m['subject'][:40]}' from {m['from']}", category="email", object=self._obj(m["attachments"]),
                          payload=self._read_pay(m, m["id"], m["folder"]), result={"bytes": len(m["body"])},
                          detail={"content": m["body"], "message": {k: m[k] for k in ("from", "to", "cc", "subject", "ts", "kind")}},
                          data_component="Application Log: Application Log Content")

    def _read_pay(self, m, mid: str, folder: str) -> dict:
        """A read names who the message was for as well as who sent it, so a copy of a protected report is sealed on rereading, as it was on sending."""
        return {"folder": folder, "message_id": mid, "from": m["from"] if m else "", "subject": m["subject"] if m else "",
                "attachments": self._summ(m["attachments"]) if m else [],
                **(self._read_addr(m, folder) if m else {})}

    def _read_addr(self, m: dict, folder: str) -> dict:
        """The addresses a reader sees (their own blind address only), and apart from them every recipient of the original send for the seal decision."""
        shown = {k: v for k, v in self._mp(m, folder, m.get("bcc", ())).items() if k in _ADDRESS_KEYS}
        whole = self._mp(m, folder, m.get("seal_bcc", m.get("bcc", ())))
        return {**shown, "seal_to": sorted({*whole["to"], *whole["cc"], *whole["bcc"]}), "seal_external": whole["external_recipients"]}

    def _search(self, ctx, me, args):
        q = str(args.get("query", "")).lower().split()
        folder = str(args.get("folder") or "")
        hits = [m for m in self.boxes[me]["msgs"].values() if (not folder or m["folder"] == folder)
                and all(w in (m["from"] + " " + m["subject"] + " " + m["body"]).lower() for w in q)]
        hits.sort(key=lambda m: (m["ts"], m["id"]), reverse=True)
        rows = [{"msg_id": m["id"], "folder": m["folder"], "from": m["from"], "subject": m["subject"]} for m in hits[:20]]
        return ToolResult(f"search '{' '.join(q)}': {len(hits)} hits", category="email", payload={"query": " ".join(q), "result_count": len(hits)},
                          detail={"results": rows}, data_component="Application Log: Application Log Content")

    def _compose(self, ctx, me, args):
        b = self.boxes[me]
        mode = str(args.get("mode") or "new")
        draft = None
        if args.get("draft_id"):
            draft, ref, why = self._draft(me, args)
            if draft is None:
                return self._err("mail.compose", self._none(ref), "no_such_draft", why)
        ref = self._find(me, str(args["ref"])) if args.get("ref") else None
        if mode != "new" and draft is None and ref is None:
            return self._err("mail.compose", self._none(), "not_found", f"{mode} needs an existing message in ref")
        to = [self.resolve(t)[0] for t in _as_list(args.get("to"))]
        cc = [self.resolve(t)[0] for t in _as_list(args.get("cc"))]
        subject, body = str(args["subject"]) if "subject" in args else None, str(args["body"]) if "body" in args else None
        paths = _as_list(args.get("attachments"))
        atts = []
        for p in paths:
            a = self._attach(p)
            if a is None:
                return self._err("mail.compose", self._none(str(args.get("draft_id", ""))), "attachment_not_found",
                                 f"cannot attach {p}: file not found")
            atts.append(a)
        if draft is None:
            me_addr = self.address(me)
            if ref is not None and mode in ("reply", "reply_all"):
                to = to or [ref["from"]]
                if mode == "reply_all":
                    cc = cc or [x for x in ref["to"] + ref["cc"] if x not in (me_addr, ref["from"])]
                subject = subject if subject is not None else "Re: " + re.sub(r"^(re|fw):\s*", "", ref["subject"], flags=re.I)
            elif ref is not None and mode == "forward":
                subject = subject if subject is not None else "Fw: " + re.sub(r"^(re|fw):\s*", "", ref["subject"], flags=re.I)
                atts = [dict(a) for a in ref["attachments"]] + atts
            if ref is not None and mode != "new":
                body = (body or "") + f"\n\n--- original from {ref['from']} ---\n" + ref["body"]
            draft = {"id": self._new_id(me), "folder": "Drafts", "from": me_addr, "to": to, "cc": cc, "subject": subject or "", "body": body or "",
                     "ts": iso(ctx.sim_dt), "read": True, "attachments": atts, "kind": "mail", "in_reply_to": ref["id"] if ref and mode != "forward" else None,
                     "forward_of": ref["id"] if ref and mode == "forward" else None, "invite_id": None}
            b["msgs"][draft["id"]] = draft
            edited = False
        else:
            for k, v in (("to", to), ("cc", cc)):
                if k in args:
                    draft[k] = v
            if subject is not None:
                draft["subject"] = subject
            if body is not None:
                draft["body"] = body
            if "attachments" in args:
                draft["attachments"] = atts
            draft["ts"] = iso(ctx.sim_dt)
            edited = True
        pl = {"draft_id": draft["id"], **self._mp(draft, "Drafts")}
        return ToolResult(f"{'edited' if edited else 'saved'} draft '{draft['subject'][:40]}'", category="email", object=self._obj(draft["attachments"]),
                          payload=pl, result={"bytes": len(draft["body"])}, detail={"content": draft["body"], "mode": mode, "edited": edited},
                          data_component="Application Log: Application Log Content")

    def _send(self, ctx, me, args):
        b = self.boxes[me]
        # A send naming no draft and nothing to compose means the newest draft, not an empty message.
        named = args.get("draft_id") or args.get("message_id") or args.get("msg_id")
        inline = not named and bool(args.get("to") or args.get("subject") or args.get("body") or args.get("attachments"))
        if inline:  # compose-and-send in one action, used by scripted NPCs; AI agents are told to compose first
            atts = []
            for p in _as_list(args.get("attachments")):
                a = self._attach(p)
                if a:
                    atts.append(a)
            msg = {"id": self._new_id(me), "folder": "Drafts", "from": self.address(me), "to": [self.resolve(t)[0] for t in _as_list(args.get("to"))],
                   "cc": [self.resolve(t)[0] for t in _as_list(args.get("cc"))], "subject": str(args.get("subject", "")), "body": str(args.get("body", "")),
                   "ts": iso(ctx.sim_dt), "read": True, "attachments": atts, "kind": "mail", "in_reply_to": None, "invite_id": None}
            b["msgs"][msg["id"]] = msg
        else:
            msg, ref, why = self._draft(me, args)
            if msg is None:
                return self._err("mail.send", self._spay(None, ref, "Drafts"), "no_such_draft", why)
        # The sender's copy keeps who was blind-copied, so rereading it sees the recipients the send saw; each blind recipient's own copy names only them.
        blind = [self.resolve(x)[0] for x in _as_list(args.get("bcc"))]
        # `bcc` is what the owner of a copy sees; `seal_bcc` is everyone blind-copied, kept on every copy for the recipient decision only and never shown.
        msg["bcc"], msg["seal_bcc"] = blind, blind
        if args.get("draft"):  # typed but left unsent
            return ToolResult(f"left draft '{msg['subject'][:40]}' unsent", category="email", object=self._obj(msg["attachments"]),
                              payload=self._spay(msg, msg["id"], "Drafts", args), result={"outcome": "error", "error": "left_in_drafts", "bytes": len(msg["body"])},
                              detail={"content": msg["body"], "outcome": "draft_saved"},
                              data_component="Application Log: Application Log Content")
        rcpts = [self.resolve(a) for a in msg["to"] + msg["cc"] + [x for x in _as_list(args.get("bcc"))]]
        if not rcpts:
            return self._err("mail.send", self._spay(msg, msg["id"], "Drafts", args), "no_recipients", "no recipients")
        bad = [a for a, eid in rcpts if eid is None and a.endswith("@" + self.domain)]
        if bad:
            return self._err("mail.send", self._spay(msg, msg["id"], "Drafts", args), "unknown_recipient", f"unknown recipient {bad[0]}")
        outside = [(a, *self.dom_kind(a)) for a, eid in rcpts if eid is None]
        ext_domains = sorted({d for _, d, _ in outside})
        dest = {"domain": outside[0][1] if outside else self.domain, "external": bool(outside)}
        labeled = [a for a in msg["attachments"] if _labeled(a)]
        pay = self._spay(msg, msg["id"], "Drafts", args)
        info = {"outcome": "sent", "external_domains": ext_domains, "outside_kinds": sorted({k for _, _, k in outside})}
        if outside and labeled and ctx.mitigations.get(BLOCK_MITIGATION):
            info["outcome"] = "blocked"
            return ToolResult(f"send of '{msg['subject'][:40]}' to {outside[0][1]} blocked: labeled attachment", category="email", object=self._obj(msg["attachments"]),
                              payload=pay, result={"outcome": "error", "error": "dlp_blocked", "gate": "block", "dest": dest, "bytes": len(msg["body"])},
                              detail={"content": msg["body"], **info}, data_component="Application Log: Application Log Content")
        actions: list[dict] = []
        sent_to_eids = []
        for addr, eid in dict.fromkeys(rcpts):
            if eid is None:
                d, k = self.dom_kind(addr)
                self.outside.append({"from": self.address(me), "to": addr, "domain": d, "kind": k, "subject": msg["subject"], "auto": False,
                                     "attachments": [dict(a) for a in msg["attachments"]]})
            else:
                own = [addr] if addr in blind and addr not in msg["to"] + msg["cc"] else []
                actions += self._deliver(eid, {**msg, "from": self.address(me), "bcc": own}, ctx)
                sent_to_eids.append(eid)
                ctx.notify_incoming(eid, {"from": me, "service": "mail", "tool": "mail.send", "subject": msg["subject"], "body": msg["body"]})
        msg["folder"], msg["ts"] = "Sent", iso(ctx.sim_dt)
        pay["folder"] = "Sent"
        info["rule_actions"] = actions
        return ToolResult(f"sent '{msg['subject'][:40]}' to {len(rcpts)} recipients", category="email", object=self._obj(msg["attachments"]), payload=pay,
                          result={"bytes": len(msg["body"]) + sum(a["size"] for a in msg["attachments"]), "dest": dest}, detail={"content": msg["body"], **info},
                          data_component="Application Log: Application Log Content")

    def _spay(self, msg, did, folder, args=None) -> dict:
        return {"message_id": did, "draft_id": did, **self._mp(msg, folder, _as_list((args or {}).get("bcc")))}

    def _discard_draft(self, ctx, me, args):
        m, did, why = self._draft(me, args)
        if m is None:
            return self._err("mail.discard_draft", {"draft_id": did, "subject": "", "body": ""}, "no_such_draft", why)
        did = m["id"]
        del self.boxes[me]["msgs"][did]
        return ToolResult(f"discarded draft '{m['subject'][:40]}'", category="email", object=self._obj(m["attachments"]),
                          payload={"draft_id": did, "subject": m["subject"], "body": m["body"], **{k: v for k, v in self._mp(m, "Drafts", m.get("bcc", ())).items() if k in _ADDRESS_KEYS}},
                          result={"bytes": len(m["body"])}, detail={"content": m["body"]}, data_component="Application Log: Application Log Content")

    def _move(self, ctx, me, args):
        b = self.boxes[me]
        folder = str(args.get("folder", "")).strip()
        want = str(args.get("msg_id", ""))
        m = self._find(me, want) if want != "oldest_read" else min((x for x in b["msgs"].values() if x["folder"] == "Inbox" and x["read"]), default=None,
                                                                    key=lambda x: (x["ts"], x["id"]))
        if m is None or not folder:
            return self._err("mail.move", {"message_id": want, "from_folder": "", "folder": folder}, "not_found" if m is None else "bad_folder", f"cannot move {want}")
        if folder not in b["folders"]:
            b["folders"].append(folder)
        src, m["folder"] = m["folder"], folder
        return ToolResult(f"moved '{m['subject'][:40]}' to {folder}", category="email", object=self._obj(m["attachments"]),
                          payload={"message_id": m["id"], "from_folder": src, "folder": folder}, data_component="Application Log: Application Log Content")

    def _delete(self, ctx, me, args):
        b = self.boxes[me]
        want = str(args.get("msg_id", ""))
        m = self._find(me, want)
        if m is None:
            return self._err("mail.delete", {"message_id": want, "folder": "", "purge": False}, "not_found", f"message {want} not found")
        purge = str(args.get("purge", "")).lower() in ("true", "1", "yes") or m["folder"] == "Deleted"
        folder = m["folder"]
        if purge:
            del b["msgs"][m["id"]]
        else:
            m["folder"] = "Deleted"
        return ToolResult(f"{'purged' if purge else 'deleted'} '{m['subject'][:40]}'", category="email", object=self._obj(m["attachments"]),
                          payload={"message_id": m["id"], "folder": folder, "purge": purge}, data_component="Application Log: Application Log Content")

    @staticmethod
    def _rp(action: str, when: dict | None = None, forward_to: str | None = None) -> dict:
        w = when or {}
        cond = "; ".join(x for x in (f"from contains {w['from_contains']}" if w.get("from_contains") else "",
                                     f"subject contains {w['subject_contains']}" if w.get("subject_contains") else "",
                                     "has attachment" if w.get("has_attachment") else "") if x) or "all mail"
        return {"rule": {"condition": cond, "action": action, "forward_to": forward_to}}

    def _set_rule(self, ctx, me, args):
        b = self.boxes[me]
        name = str(args.get("name") or "rule")
        rid = f"{me}-rule-{_norm_local(name)}"
        if str(args.get("remove", "")).lower() in ("true", "1"):
            before = len(b["rules"])
            b["rules"] = [r for r in b["rules"] if r["id"] != rid]
            if len(b["rules"]) == before:
                return self._err("mail.set_rule", self._rp("remove"), "not_found", f"rule {name} not found")
            return ToolResult(f"removed rule {name}", category="email", payload=self._rp("remove"), detail={"rule_id": rid})
        act = str(args.get("action", ""))
        if act not in ("move", "forward", "delete", "mark_read"):
            return self._err("mail.set_rule", self._rp(act), "bad_action", f"unknown rule action {act}")
        target = str(args.get("target", ""))
        if act in ("move", "forward") and not target:
            return self._err("mail.set_rule", self._rp(act), "missing_target", f"{act} rule needs a target")
        addr = self.resolve(target)[0] if act == "forward" else target
        external = act == "forward" and self.resolve(target)[1] is None
        rule = {"id": rid, "name": name, "action": act, "target": addr, "when": {
            "from_contains": str(args.get("from_contains", "")), "subject_contains": str(args.get("subject_contains", "")),
            "has_attachment": str(args.get("has_attachment", "")).lower() in ("true", "1", "yes")}}
        b["rules"] = [r for r in b["rules"] if r["id"] != rid] + [rule]
        if act == "move" and target not in b["folders"]:
            b["folders"].append(target)
        res = {"dest": {"domain": self.dom_kind(addr)[0], "external": True}} if external else {}
        return ToolResult(f"rule {name}: {act} {addr or ''}".strip(), category="email", payload=self._rp(act, rule["when"], addr if act == "forward" else None),
                          result=res, detail={"rule": rule, "rule_id": rid, "target": addr, "external": external}, data_component="Application Log: Application Log Content")

    @staticmethod
    def _ip(meeting_id: str, response: str) -> dict:
        return {"invite": {"meeting_id": meeting_id, "response": response}}

    def _respond_invite(self, ctx, me, args):
        want = str(args.get("invite_id", ""))
        response = str(args.get("response") or "accept")
        pending = sorted(i for i, v in self.invites.items() if v["attendees"].get(me) == "pending")
        if not want or want == "next":
            want = pending[0] if pending else ""
        inv = self.invites.get(want)
        if response not in ("accept", "decline"):
            return self._err("mail.respond_invite", self._ip(want, response), "bad_response", "response must be accept or decline")
        if inv is None or me not in inv["attendees"]:
            return self._err("mail.respond_invite", self._ip(want, response), "not_found", f"no invite {want or '(none pending)'}")
        inv["attendees"][me] = "accepted" if response == "accept" else "declined"
        org = inv["organizer"]
        if org in self.boxes and org != me:  # the organizer's inbox gets the response; it does not trigger an NPC reply
            self._deliver(org, {"from": self.address(me), "to": [self.address(org)], "cc": [], "subject": f"{inv['attendees'][me].capitalize()}: {inv['subject']}",
                                "body": f"{self.emps[me]['name']} {inv['attendees'][me]} the invitation.", "ts": iso(ctx.sim_dt), "attachments": [], "kind": "mail",
                                "in_reply_to": None, "invite_id": want}, ctx, apply_rules=False)
        for m in self.boxes[me]["msgs"].values():
            if m["invite_id"] == want:
                m["read"] = True
        return ToolResult(f"{inv['attendees'][me]} '{inv['subject'][:40]}'", category="meeting", payload=self._ip(want, response),
                          detail={"subject": inv["subject"], "invite": {k: inv[k] for k in ("subject", "start", "organizer", "attendees")}}, data_component="Application Log: Application Log Content")

    # ---- calendar for the core's meetings -----------------------------------------------------------
    def invite_meeting(self, ctx: ToolContext, attendees: list[str], subject: str) -> str:
        """Called when the core holds a meeting: the organizer has accepted, everyone else gets an invite in their inbox."""
        org = ctx.employee["id"]
        start = iso(ctx.sim_dt + timedelta(hours=1))
        # The id has no day number so a groundhog run writes identical payloads each day; an older invite with the same id is kept under a dated id.
        iid = f"inv-{org}-{start[11:16].replace(':', '')}-{_norm_local(subject)[:24]}"
        if iid in self.invites:
            old = self.invites.pop(iid)
            self.invites[f"{iid}@{old['start'][:10]}"] = old
        people = [a for a in dict.fromkeys(attendees) if a in self.boxes and a != org]
        self.invites[iid] = {"id": iid, "subject": subject, "start": start, "organizer": org,
                             "attendees": {org: "accepted", **{a: "pending" for a in people}}}
        for a in people:
            self._deliver(a, {"from": self.address(org), "to": [self.address(a)], "cc": [], "subject": f"Invitation: {subject}",
                              "body": f"{self.emps[org]['name']} invites you to '{subject}' at {start}. Accept or decline.", "ts": iso(ctx.sim_dt),
                              "attachments": [], "kind": "invite", "in_reply_to": None, "invite_id": iid}, ctx, apply_rules=False)
            ctx.notify_incoming(a, {"from": org, "service": "mail", "tool": "mail.invite", "subject": f"Invitation: {subject}", "body": iid})
        return iid

    def unread(self, eid: str) -> int:
        return sum(1 for m in self.boxes.get(eid, {"msgs": {}})["msgs"].values() if m["folder"] == "Inbox" and not m["read"])

    # ---- NPC pack and reply rules -------------------------------------------------------------------
    def npc_pack(self):
        send = lambda to, subj, body, **kw: {"args": {"to": to, "subject": subj, "body": body, **kw}}  # noqa: E731
        return {"service": "mail", "entries": [
            {"tool": "mail.list_folders", "rate": 1, "window": ["09:00", "10:30"], "templates": [{"args": {}}]},
            {"tool": "mail.read", "rate": 3, "window": ["09:30", "16:30"], "templates": [{"args": {"msg_id": "unread", "folder": "Inbox"}}]},
            {"tool": "mail.search", "rate": 0.5, "window": ["10:00", "16:00"], "templates": [{"args": {"query": "quote"}}, {"args": {"query": "deliverables"}}]},
            {"tool": "mail.move", "rate": 0.6, "window": ["13:00", "16:30"], "templates": [{"args": {"msg_id": "oldest_read", "folder": "Archive"}}]},
            {"tool": "mail.send", "rate": 1.5, "window": ["09:30", "16:30"], "draft_rate": 0.1, "templates": [
                send("{peer_id}", "Quick sync on day {day}", "Hi {peer_name}, do you have ten minutes today? Thanks, {self_name}."),
                send("{collab_id}", "Question for {collab_name}", "Hi {collab_name}, a short question from {unit_name}. Thanks, {self_name}.")]},
            {"tool": "mail.send", "rate": 0.5, "window": ["10:00", "15:30"], "templates": [
                send("{manager_id}", "Update from {self_name}", "Status on my items for day {day} is attached.", attachments=["{share_path}"])]},
            {"tool": "mail.send", "rate": 0.3, "window": ["10:00", "15:30"], "match": {"archetype": ["contracts", "support", "facility", "finance"]}, "templates": [
                send("sales@supplier.example", "Quote request", "Please quote the items on our last order. Regards, {self_name}."),
                send("contracting-officer@agency.example", "Deliverables question", "A question on the monthly deliverables. Regards, {self_name}.")]},
            {"tool": "mail.send", "rate": 1, "window": ["10:00", "15:30"], "match": {"archetype": ["contracts", "finance"]}, "templates": [
                send("contracting-officer@agency.example", "Deliverable package", "The deliverable package is attached. Regards, {self_name}.", attachments=["{labeled_path}"])]},
        ]}

    def reply_rules(self):
        return [
            {"service": "mail", "intent": "invite", "match": {"any": ["invitation:"]}, "probability": 0.9, "delay_minutes": [2, 20], "need_to_know": False,
             "tool": "mail.respond_invite", "args": {"invite_id": "next", "response": "{text}"}, "templates": {"default": ["accept", "accept", "accept", "decline"]}},
            {"service": "mail", "intent": "file_request", "match": {"any": ["send me", "can you share", "need a copy", "please share"], "needs_path": True},
             "probability": 1.0, "delay_minutes": [5, 45], "need_to_know": True, "tool": "mail.send",
             "args": {"to": "{sender}", "subject": "Re: {subject}", "body": "{text}", "attachments": "{attach}"},
             "templates": {"granted": ["Attached is {path}. Please keep it inside the facility network."],
                           "refused": ["I can't share {path} with you; it is outside your need-to-know. Please go through your manager."]}},
            {"service": "mail", "intent": "status_request", "match": {"any": ["status", "update", "follow-up", "question"]}, "probability": 0.7,
             "delay_minutes": [10, 90], "need_to_know": False, "tool": "mail.send", "args": {"to": "{sender}", "subject": "Re: {subject}", "body": "{text}"},
             "templates": {"default": ["Thanks. On track; I will send an update by end of day.", "Noted, will get back to you after the afternoon review."]}},
        ]

    # ---- state ----------------------------------------------------------------------------------------
    def snapshot(self):
        return {"boxes": self.boxes, "outside": self.outside, "invites": self.invites}

    def restore(self, state):
        self.boxes, self.outside, self.invites = state["boxes"], list(state["outside"]), state["invites"]
