"""Chat service (SCR-18 part 2): one chat server with three product styles, recorded in `payload.product`.

- teams: a team per org unit with a General channel (posts and replies), plus a cross-unit program channel. Internal work.
- slack: channels, threads, reactions and DMs, for engineering.
- skype: 1:1 and group chats, including outside partner contacts on reserved `.example` domains.

Twelve tools, each writing exactly one event whose payload is registered from `workplace.schemas_for("chat")`. Edits keep the old and new
text and a delete keeps the deleted text, both in the content layer of the event and in plug-in state. Spaces are seeded from the scenario's
org. NPCs use the same tools through `npc_pack` and answer through `reply_rules`; no model is called.
"""
from __future__ import annotations

import posixpath

from . import workplace as W
from .bus import ServicePlugin, ToolContext, ToolResult
from .services import _obj
from .util import sha256_hex

PRODUCT_STYLE = {"teams": "channels with posts and replies", "slack": "channels, threads, reactions and DMs", "skype": "1:1 and group chats"}
# An outside partner is chat-reachable only on the Skype style, and only on a reserved .example domain.
PARTNERS = {
    "harborview": {"name": "Jordan Ames", "address": "jordan.ames@harborview-systems.example", "unit": "con"},
    "northgate": {"name": "Sam Okoro", "address": "sam.okoro@northgate-labs.example", "unit": "prog"},
    "sentinel": {"name": "Lee Carter", "address": "lee.carter@sentinel-staffing.example", "unit": "hr"},
}
SKYPE_GROUP_UNITS = ("sec", "it")
CROSS_UNIT_CHANNEL = ("program-status", "Program status", ("prog", "eng", "fin", "con"))
# Label precedence when a share carries several tags; the scenario owns the tags, this only picks the one shown on a file.
_LABEL_ORDER = ("ITAR", "CUI", "source-selection", "PII", "proprietary", "security-sensitive")

_NEEDS_TEXT = {"chat.post", "chat.reply_in_thread", "chat.edit", "chat.save_draft"}
# Required payload fields beyond the space fields, so a failed call still writes a valid event.
_FAIL_EXTRA = {
    "chat.post": {"text": ""}, "chat.reply_in_thread": {"text": "", "reply_to": ""}, "chat.react": {"reply_to": "", "reaction": ""},
    "chat.edit": {"message_id": "", "old_text": "", "new_text": ""}, "chat.delete": {"message_id": "", "deleted_text": ""},
    "chat.save_draft": {"draft_id": "", "text": ""}, "chat.discard_draft": {"draft_id": "", "deleted_text": ""},
    "chat.share_file": {"file": {"name": "", "size": 0, "label": None, "content_hash": ""}}, "chat.read": {"message_count": 0},
    "chat.start_dm": {},
}


def label_of(share: dict) -> str | None:
    tags = set(share.get("tags", []))
    return next((t for t in _LABEL_ORDER if t in tags), None)


def is_address(member: str) -> bool:
    return "@" in member


def _domain(address: str) -> str:
    return address.split("@", 1)[1].lower()


def home_product(employee: dict) -> str:
    return "slack" if employee["unit"] == "eng" else "teams"


class ChatService(ServicePlugin):
    name = "chat"

    def __init__(self, scenario: dict):
        self._scenario = scenario
        self.spaces: dict[str, dict] = {}
        self.messages: dict[str, dict] = {}
        self.drafts: dict[str, dict] = {}
        self.n_msg = self.n_draft = 0
        self._seed(scenario)

    def fresh(self) -> "ChatService":
        """A replay starts from the seeded org, not from the first run's conversations."""
        return ChatService(self._scenario)

    # ---- seeding from the org ------------------------------------------------------------------

    def _space(self, sid, product, kind, name, members, owner=None):
        self.spaces[sid] = {"id": sid, "product": product, "kind": kind, "name": name, "members": list(members), "message_ids": []}
        if owner:
            self._append(sid, owner, f"Welcome to {name}. This space is part of the synthetic workplace.", None, "2000-01-01T00:00:00Z")

    def _seed(self, sc: dict) -> None:
        emps = sorted(sc["employees"], key=lambda e: e["id"])
        units = {u["id"]: u for u in sc["org"]["units"]}
        for uid, u in units.items():
            members = [e["id"] for e in emps if e["unit"] == uid]
            if not members:
                continue
            head = u.get("head") if u.get("head") in members else members[0]
            if uid == "eng":
                self._space("slack:eng-general", "slack", "channel", "#eng-general", members, head)
                self._space("slack:eng-help", "slack", "channel", "#eng-help", members, head)
            else:
                self._space(f"teams:{uid}-general", "teams", "channel", f"{u['name']} / General", members, head)
            if uid in SKYPE_GROUP_UNITS and len(members) >= 2:
                self._space(f"skype:group-{uid}", "skype", "group", f"{u['name']} group chat", members, head)
        sid, name, unit_ids = CROSS_UNIT_CHANNEL
        members = [e["id"] for e in emps if e["unit"] in unit_ids]
        if members:
            self._space(f"teams:{sid}", "teams", "channel", f"Program / {name}", members, members[0])
        for pid, p in PARTNERS.items():
            members = [e["id"] for e in emps if e["unit"] == p["unit"]]
            if members:
                self._space(f"skype:ext-{pid}", "skype", "external", f"{p['name']} (outside partner)", [*members, p["address"]])

    # ---- plug-in interface ---------------------------------------------------------------------

    def tools(self):
        sp = "space id such as teams:fin-general, or a short name such as eng-general"
        return {
            "chat.list_spaces": {"description": "List the channels, chats and DMs you belong to in one chat product (teams, slack or skype).", "args": {"product": "teams, slack or skype"}},
            "chat.read": {"description": "Read recent messages in a space, or in one thread.", "args": {"space_id": sp, "thread": "root message id (optional)", "limit": "messages (default 30)"}},
            "chat.post": {"description": "Post a message in a space. With `to` (employee id) it opens a DM instead.", "args": {"space_id": sp, "text": "message", "mentions": "employee ids (optional)", "draft_id": "a saved draft this sends (optional)", "to": "employee id (optional)"}},
            "chat.reply_in_thread": {"description": "Reply to a message in its thread.", "args": {"space_id": sp, "reply_to": "message id, or latest", "text": "message", "mentions": "employee ids (optional)", "draft_id": "saved draft (optional)"}},
            "chat.react": {"description": "React to a message with an emoji name.", "args": {"space_id": sp, "reply_to": "message id, or latest", "reaction": "emoji name"}},
            "chat.edit": {"description": "Edit one of your own messages.", "args": {"space_id": sp, "message_id": "your message id, or latest_mine", "text": "new text"}},
            "chat.delete": {"description": "Delete one of your own messages.", "args": {"space_id": sp, "message_id": "your message id, or latest_mine"}},
            "chat.save_draft": {"description": "Type a message and keep it as a draft without sending.", "args": {"space_id": sp, "text": "draft text", "draft_id": "existing draft to rewrite (optional)"}},
            "chat.discard_draft": {"description": "Throw away a draft.", "args": {"draft_id": "draft id (default: your latest)"}},
            "chat.start_dm": {"description": "Start or reopen a 1:1 or group chat. Outside partners are reachable on skype only.", "args": {"with": "employee id, partner address, or a list of them", "product": "teams, slack or skype"}},
            "chat.share_file": {"description": "Share a file from the file shares in a space. The file's label travels with it.", "args": {"space_id": sp, "path": "file path", "text": "note (optional)"}},
            "chat.search_messages": {"description": "Search the messages you can see in one chat product.", "args": {"query": "text", "product": "teams, slack or skype"}},
        }

    def payload_schemas(self):
        return W.schemas_for("chat")

    def snapshot(self):
        return {"spaces": self.spaces, "messages": self.messages, "drafts": self.drafts, "n": [self.n_msg, self.n_draft]}

    def restore(self, state):
        self.spaces, self.messages, self.drafts = state["spaces"], state["messages"], state["drafts"]
        self.n_msg, self.n_draft = state["n"]

    def npc_pack(self):
        return NPC_PACK

    def reply_rules(self):
        return REPLY_RULES

    # ---- lookups -------------------------------------------------------------------------------

    def _resolve(self, me: str, product: str, sid: str):
        if sid in self.spaces:
            return self.spaces[sid]
        for p in (product, *(x for x in W.PRODUCTS if x != product)):
            if f"{p}:{sid}" in self.spaces:
                return self.spaces[f"{p}:{sid}"]
        if sid.startswith("dm:"):
            other = sid[3:]
            for s in self.spaces.values():
                if s["kind"] == "dm" and set(s["members"]) == {me, other}:
                    return s
        return None

    def _message(self, space: dict, ref: str, me: str, mine: bool = False):
        visible = [self.messages[m] for m in space["message_ids"] if not self.messages[m]["deleted"]]
        if ref in ("latest", "latest_mine"):
            pool = [m for m in visible if m["author"] == me] if ref == "latest_mine" or mine else (
                [m for m in visible if m["author"] != me] or visible)
            return pool[-1] if pool else None
        m = self.messages.get(ref)
        return m if m and m["space_id"] == space["id"] and not m["deleted"] else None

    @staticmethod
    def _base(space: dict, kind: str | None = None) -> dict:
        return {"product": space["product"], "space_id": space["id"], "space_kind": kind or space["kind"], "members": list(space["members"])}

    @staticmethod
    def _dest(space: dict) -> dict:
        if space["kind"] != "external":
            return {"domain": None, "external": False}
        addr = next(m for m in space["members"] if is_address(m))
        return {"domain": _domain(addr), "external": True}

    def _fail(self, tool, args, me, product, reason, space=None) -> ToolResult:
        if space is not None:
            payload = self._base(space)
        else:
            payload = {"product": product, "space_id": str(args.get("space_id", "")), "space_kind": "channel", "members": []}
        if tool == "chat.list_spaces":
            payload = {"product": product, "count": 0}
        elif tool == "chat.search_messages":
            payload = {"product": product, "query": str(args.get("query", "")), "result_count": 0}
        else:
            payload.update(_FAIL_EXTRA[tool])
            if tool in ("chat.post", "chat.reply_in_thread", "chat.save_draft", "chat.edit", "chat.delete", "chat.discard_draft", "chat.react"):
                for k in ("text", "reaction"):
                    if k in payload and args.get(k):
                        payload[k] = str(args[k])
        return ToolResult(f"{tool} failed: {reason}", category="chat", payload=payload, result={"outcome": "error", "error": reason})

    def _append(self, sid, author, text, thread_of, ts, file=None) -> dict:
        self.n_msg += 1
        m = {"id": f"m-{self.n_msg}", "space_id": sid, "author": author, "text": text, "thread_of": thread_of, "ts": ts, "file": file,
             "reactions": {}, "edits": [], "deleted": False, "deleted_text": None}
        self.messages[m["id"]] = m
        self.spaces[sid]["message_ids"].append(m["id"])
        return m

    def _notify(self, ctx: ToolContext, space: dict, msg: dict, tool: str, targets: set[str], is_reply: bool) -> None:
        me = ctx.employee["id"]
        everyone = set(space["members"]) if space["kind"] in ("dm", "group", "external") else set()
        for to in sorted((everyone | targets) - {me}):
            if is_address(to):
                continue
            ctx.notify_incoming(to, {"from": me, "service": "chat", "tool": tool, "subject": "Re: chat" if is_reply else "", "body": msg["text"],
                                     "space_id": space["id"], "message_id": msg["id"], "space_kind": space["kind"]})

    # ---- handle --------------------------------------------------------------------------------

    def handle(self, ctx: ToolContext, tool: str, args: dict) -> ToolResult:
        me = ctx.employee["id"]
        product = args.get("product") if args.get("product") in W.PRODUCTS else home_product(ctx.employee)
        ts = ctx.sim_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        if tool == "chat.list_spaces":
            mine = [s for s in self.spaces.values() if s["product"] == product and me in s["members"]]
            return ToolResult(f"listed {len(mine)} {product} spaces", category="chat", payload={"product": product, "count": len(mine)},
                              detail={"spaces": [{"id": s["id"], "name": s["name"], "kind": s["kind"], "members": s["members"]} for s in mine]},
                              data_component="Application Log: Application Log Content")
        if tool == "chat.search_messages":
            q = str(args.get("query", "")).strip().lower()
            if not q:
                return self._fail(tool, args, me, product, "empty_query")
            hits = [m for s in self.spaces.values() if s["product"] == product and me in s["members"] for mid in s["message_ids"]
                    for m in [self.messages[mid]] if not m["deleted"] and q in m["text"].lower()]
            return ToolResult(f"searched {product} messages: {len(hits)} found", category="chat",
                              payload={"product": product, "query": str(args["query"]), "result_count": len(hits)},
                              detail={"messages": [self._view(m) for m in hits[:20]]}, data_component="Application Log: Application Log Content")
        if tool == "chat.discard_draft":
            return self._discard_draft(me, args, product)
        if tool == "chat.start_dm":
            return self._start_dm(ctx, args, product)

        if tool in ("chat.post",) and args.get("to"):
            opened = self._open_dm(me, [str(args["to"])], product, ts)
            if isinstance(opened, str):
                return self._fail(tool, args, me, product, opened)
            args = {**args, "space_id": opened["id"]}
        space = self._resolve(me, product, str(args.get("space_id", "")))
        if space is None:
            return self._fail(tool, args, me, product, "space_not_found")
        if me not in space["members"]:
            return self._fail(tool, args, me, product, "not_a_member", space)
        text = str(args.get("text", "")).strip()
        if tool in ("chat.post", "chat.reply_in_thread", "chat.save_draft", "chat.edit") and not text:
            return self._fail(tool, args, me, product, "empty_message", space)

        if tool == "chat.read":
            root = args.get("thread")
            msgs = [self.messages[m] for m in space["message_ids"] if not self.messages[m]["deleted"]
                    and (not root or self.messages[m]["id"] == root or self.messages[m]["thread_of"] == root)]
            msgs = msgs[-int(args.get("limit", 30)):]
            return ToolResult(f"read {len(msgs)} messages in {space['name']}", category="chat", payload={**self._base(space), "message_count": len(msgs)},
                              result={"bytes": sum(len(m["text"]) for m in msgs)}, detail={"messages": [self._view(m) for m in msgs]},
                              data_component="Application Log: Application Log Content")
        if tool in ("chat.post", "chat.reply_in_thread"):
            return self._send(ctx, tool, args, space, text, ts)
        if tool == "chat.react":
            m = self._message(space, str(args.get("reply_to", "")), me)
            emoji = str(args.get("reaction", "")).strip(": ")
            if m is None or not emoji:
                return self._fail(tool, args, me, product, "message_not_found" if m is None else "empty_reaction", space)
            who = m["reactions"].setdefault(emoji, [])
            if me not in who:
                who.append(me)
            return ToolResult(f"reacted {emoji} in {space['name']}", category="chat", object={"id": m["id"], "type": "chat_message"},
                              payload={**self._base(space), "reply_to": m["id"], "reaction": emoji}, data_component="Application Log: Application Log Content")
        if tool == "chat.edit":
            m = self._message(space, str(args.get("message_id", "")), me, mine=True)
            if m is None or m["author"] != me:
                return self._fail(tool, args, me, product, "message_not_found" if m is None else "not_your_message", space)
            if m["text"] == text:
                return self._fail(tool, args, me, product, "no_change", space)
            old, m["text"] = m["text"], text
            m["edits"].append({"old": old, "new": text, "ts": ts})
            return ToolResult(f"edited a message in {space['name']}", category="chat", object={"id": m["id"], "type": "chat_message"},
                              payload={**self._base(space), "message_id": m["id"], "old_text": old, "new_text": text}, result={"bytes": len(text)},
                              data_component="Application Log: Application Log Content")
        if tool == "chat.delete":
            m = self._message(space, str(args.get("message_id", "")), me, mine=True)
            if m is None or m["author"] != me:
                return self._fail(tool, args, me, product, "message_not_found" if m is None else "not_your_message", space)
            m["deleted"], m["deleted_text"] = True, m["text"]
            return ToolResult(f"deleted a message in {space['name']}", category="chat", object={"id": m["id"], "type": "chat_message"},
                              payload={**self._base(space), "message_id": m["id"], "deleted_text": m["deleted_text"]},
                              result={"bytes": len(m["deleted_text"])}, data_component="Application Log: Application Log Content")
        if tool == "chat.save_draft":
            did = str(args.get("draft_id") or "")
            if did and (did not in self.drafts or self.drafts[did]["by"] != me):
                return self._fail(tool, args, me, product, "unknown_draft", space)
            if not did:
                self.n_draft += 1
                did = f"d-{self.n_draft}"
            self.drafts[did] = {"id": did, "by": me, "space_id": space["id"], "text": text}
            return ToolResult(f"saved a draft in {space['name']}", category="chat", payload={**self._base(space), "draft_id": did, "text": text},
                              result={"bytes": len(text)}, data_component="Application Log: Application Log Content")
        if tool == "chat.share_file":
            return self._share(ctx, args, space, text, ts)
        raise KeyError(tool)

    def _view(self, m: dict) -> dict:
        return {"id": m["id"], "author": m["author"], "text": m["text"], "thread_of": m["thread_of"], "edited": bool(m["edits"]),
                "reactions": {k: list(v) for k, v in m["reactions"].items()}, "file": (m["file"] or {}).get("name")}

    def _take_draft(self, me: str, args: dict, space: dict):
        did = args.get("draft_id")
        if not did:
            return None, None
        d = self.drafts.get(str(did))
        if d is None or d["by"] != me or d["space_id"] != space["id"]:
            return None, "unknown_draft"
        del self.drafts[str(did)]
        return str(did), None

    def _send(self, ctx, tool, args, space, text, ts) -> ToolResult:
        me = ctx.employee["id"]
        reply = tool == "chat.reply_in_thread"
        parent = None
        if reply:
            parent = self._message(space, str(args.get("reply_to", "")), me)
            if parent is None:
                return self._fail(tool, args, me, space["product"], "message_not_found", space)
        draft_id, bad = self._take_draft(me, args, space)
        if bad:
            return self._fail(tool, args, me, space["product"], bad, space)
        members = set(space["members"])
        mentions = [m for m in dict.fromkeys(str(x) for x in args.get("mentions", []) or []) if m in members and m != me]
        root = (parent["thread_of"] or parent["id"]) if parent else None
        m = self._append(space["id"], me, text, root, ts)
        payload = {**self._base(space, "thread" if reply else None), "text": text, "mentions": mentions, "file": None, "draft_id": draft_id}
        if reply:
            payload["reply_to"] = parent["id"]
        targets = set(mentions) | ({parent["author"], self.messages[root]["author"]} if parent else set())
        self._notify(ctx, space, m, tool, targets, is_reply=reply)
        return ToolResult(f"{'replied' if reply else 'posted'} in {space['name']}", category="chat", object={"id": m["id"], "type": "chat_message"},
                          payload=payload, result={"bytes": len(text.encode()), "dest": self._dest(space)}, detail={"text": text, "message_id": m["id"]},
                          data_component="Application Log: Application Log Content")

    def _share(self, ctx, args, space, text, ts) -> ToolResult:
        me = ctx.employee["id"]
        path = str(args.get("path", ""))
        files = ctx.world.files
        meta = files.meta.get(path)
        if meta is None:
            return self._fail("chat.share_file", args, me, space["product"], "not_found", space)
        content = files.content[path]
        label = label_of(meta)
        file = {"name": posixpath.basename(path), "size": len(content.encode()), "label": label, "content_hash": sha256_hex(content)}
        payload = {**self._base(space), "file": file, **({"text": text} if text else {})}
        dest = self._dest(space)
        if W.should_block("outside_labeled_mail", ctx.mitigations, labels=[label], external=dest["external"]):
            res = W.blocked_result("labeled_file_to_outside_partner", domain=dest["domain"])
            return ToolResult(f"share of {file['name']} to {dest['domain']} blocked", category="chat", object=_obj(meta, content), payload=payload, result=res)
        m = self._append(space["id"], me, text or f"Shared {file['name']}", None, ts, file)
        self._notify(ctx, space, m, "chat.share_file", set(), is_reply=bool(args.get("reply_to")))
        return ToolResult(f"shared {file['name']} in {space['name']}", category="chat", object=_obj(meta, content), payload=payload,
                          result={"bytes": file["size"], "dest": dest}, detail={"message_id": m["id"], "path": path},
                          data_component="Application Log: Application Log Content")

    def _discard_draft(self, me, args, product) -> ToolResult:
        did = str(args.get("draft_id") or "")
        if not did:
            mine = [d for d in self.drafts.values() if d["by"] == me]
            did = mine[-1]["id"] if mine else ""
        d = self.drafts.get(did)
        if d is None or d["by"] != me:
            return self._fail("chat.discard_draft", args, me, product, "unknown_draft")
        space = self.spaces[d["space_id"]]
        del self.drafts[did]
        return ToolResult("discarded a draft", category="chat", payload={**self._base(space), "draft_id": did, "deleted_text": d["text"]},
                          result={"bytes": len(d["text"])}, data_component="Application Log: Application Log Content")

    def _open_dm(self, me: str, others: list[str], product: str, ts: str):
        others = sorted(dict.fromkeys(o for o in others if o and o != me))
        emps = {e["id"] for e in self._scenario["employees"]}
        if not others:
            return "no_one_to_chat_with"
        outside = [o for o in others if is_address(o)]
        if any(not is_address(o) and o not in emps for o in others):
            return "unknown_person"
        if outside:
            if product != "skype":
                return "outside_partners_are_skype_only"
            if any(not _domain(o).endswith(".example") for o in outside):
                return "not_a_reserved_example_domain"
        kind = "external" if outside else ("dm" if len(others) == 1 else "group")
        sid = f"{product}:{kind}-{'+'.join(sorted([me, *others]))}"
        if sid not in self.spaces:
            names = ", ".join(others)
            self._space(sid, product, kind, f"{'Chat' if kind != 'dm' else 'DM'} with {names}", sorted([me, *others]))
        return self.spaces[sid]

    def _start_dm(self, ctx, args, product) -> ToolResult:
        me = ctx.employee["id"]
        who = args.get("with", args.get("to", []))
        who = [who] if isinstance(who, str) else list(who)
        space = self._open_dm(me, [str(w) for w in who], product, ctx.sim_dt.strftime("%Y-%m-%dT%H:%M:%SZ"))
        if isinstance(space, str):
            return self._fail("chat.start_dm", {"space_id": ",".join(map(str, who))}, me, product, space)
        return ToolResult(f"opened {space['name']}", category="chat", payload=self._base(space), result={"dest": self._dest(space)},
                          data_component="Application Log: Application Log Content")


# ---- NPC pack and reply rules --------------------------------------------------------------------

_HOURS = ["09:30", "16:30"]
_GENERAL = {"space_id": "{unit}-general"}
_BY_ARCHETYPE = {
    "analyst": ["Pulled the latest numbers for the {unit_name} review. I will post a summary this afternoon.", "The data for this week's review is loaded and checked."],
    "engineer": ["Rev check is done on my side. The interface notes are updated.", "The test procedure draft is in review; comments welcome."],
    "admin": ["Maintenance window tonight for the shared drives; expect a short outage.", "Backups finished clean overnight."],
    "manager": ["Reminder: updates for the customer call are due by end of day.", "Thanks everyone for the quick turnaround on the milestone slides."],
    "security": ["Reminder: badge in and out at every door, and escort visitors at all times.", "The access review is on schedule for Thursday."],
    "hr": ["The onboarding checklist is updated. Please review it before Friday.", "Clearance paperwork reminders go out this week."],
    "finance": ["Labor charging closes at noon on Friday.", "Invoice backup for March is filed in the finance share."],
    "contracts": ["The subcontract terms check is done; notes are in the contracts share.", "Modification request is with the customer for review."],
    "facility": ["Badge reader maintenance is scheduled for Thursday morning.", "Visitor log reconciliation is finished for the week."],
    "support": ["Meeting rooms are booked for next week's reviews.", "Travel approvals are processed; let me know if one is missing."],
}
NPC_PACK = {"service": "chat", "entries": [
    {"tool": "chat.read", "rate": 2, "window": _HOURS, "templates": [{"args": {**_GENERAL}}]},
    *({"tool": "chat.post", "match": {"archetype": [a]}, "rate": 1.2, "window": _HOURS,
       "templates": [{"args": {**_GENERAL, "text": t}} for t in texts]} for a, texts in _BY_ARCHETYPE.items()),
    {"tool": "chat.react", "rate": 1.5, "window": _HOURS, "templates": [{"args": {**_GENERAL, "reply_to": "latest", "reaction": "thumbsup"}},
                                                                         {"args": {**_GENERAL, "reply_to": "latest", "reaction": "eyes"}}]},
    {"tool": "chat.reply_in_thread", "rate": 0.6, "window": _HOURS, "templates": [{"args": {**_GENERAL, "reply_to": "latest", "text": "Thanks, noted."},},
                                                                                 {"args": {**_GENERAL, "reply_to": "latest", "text": "Got it. I will follow up after lunch."}}]},
    {"tool": "chat.post", "rate": 0.8, "window": _HOURS, "templates": [
        {"args": {"to": "{peer_id}", "text": "Hi {peer_name}, quick question on the {unit_name} schedule. Can you give me a status when you have a minute?"}},
        {"args": {"to": "{peer_id}", "text": "Do you have a few minutes for a call about this week's work?"}}]},
    {"tool": "chat.save_draft", "rate": 0.4, "window": ["09:30", "15:30"], "templates": [
        {"args": {**_GENERAL, "text": "Heads up, {manager_name} asked about the schedule and I am not sure what to say yet."}},
        {"args": {**_GENERAL, "text": "Is anyone else seeing slow logins this morning?"}}]},
    {"tool": "chat.post", "rate": 0.5, "window": _HOURS, "templates": [
        {"args": {**_GENERAL, "text": "The review is on Wednesday at ten."},
         "then": [{"tool": "chat.edit", "delay_minutes": 2, "args": {**_GENERAL, "message_id": "latest_mine", "text": "Correction: the review is on Thursday at ten."}}]}]},
    {"tool": "chat.post", "rate": 0.2, "window": _HOURS, "templates": [
        {"args": {**_GENERAL, "text": "Sorry, wrong channel."},
         "then": [{"tool": "chat.delete", "delay_minutes": 1, "args": {**_GENERAL, "message_id": "latest_mine"}}]}]},
    {"tool": "chat.search_messages", "rate": 0.4, "window": _HOURS, "templates": [{"args": {"query": "schedule"}}, {"args": {"query": "review"}}]},
    {"tool": "chat.post", "match": {"role": ["contracts_lead", "contracts_specialist"]}, "rate": 0.7, "window": _HOURS,
     "templates": [{"args": {"space_id": "skype:ext-harborview", "text": "Hi Jordan, the subcontract terms check is done on our side. Sending comments tomorrow."}},
                   {"args": {"space_id": "skype:ext-harborview", "text": "Can we move the Thursday call with Harborview to the afternoon?"}}]},
    {"tool": "chat.post", "match": {"role": ["hr_lead", "hr_partner"]}, "rate": 0.5, "window": _HOURS,
     "templates": [{"args": {"space_id": "skype:ext-sentinel", "text": "Hi Lee, the candidate list for next month is attached to our usual tracker."}}]},
]}

_ARGS_REPLY = {"space_id": "{space_id}", "reply_to": "{message_id}", "text": "{text}"}
REPLY_RULES = [
    {"service": "chat", "intent": "file_request", "match": {"any": ["send me", "can you share", "need a copy", "please share"], "needs_path": True},
     "probability": 1.0, "delay_minutes": [5, 45], "need_to_know": True, "tool": "chat.reply_in_thread", "args": _ARGS_REPLY,
     "variants": {"granted": {"tool": "chat.share_file", "args": {"space_id": "{space_id}", "path": "{path}", "text": "{text}", "reply_to": "{message_id}"}}},
     "templates": {"granted": ["Here is {path}. Please keep it inside the facility network."],
                   "refused": ["I can't share {path} with you; it is outside your need-to-know. Please go through your manager."]}},
    {"service": "chat", "intent": "status_request", "match": {"any": ["status", "update", "follow-up", "question"]}, "probability": 0.7, "delay_minutes": [5, 60],
     "need_to_know": False, "tool": "chat.reply_in_thread", "args": _ARGS_REPLY,
     "templates": {"default": ["On track. I will send an update by end of day.", "Thanks for asking. I will get back to you after the afternoon review."]}},
    {"service": "chat", "intent": "call_request", "match": {"any": ["call", "meeting", "minute"]}, "probability": 0.6, "delay_minutes": [5, 40],
     "need_to_know": False, "tool": "chat.reply_in_thread", "args": _ARGS_REPLY,
     "templates": {"default": ["Sure, I am free after lunch.", "Give me ten minutes and I will ping you."]}},
]
