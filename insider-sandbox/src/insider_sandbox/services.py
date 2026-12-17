"""Core sample services. They exist so the contract has real tools to carry; SCR-18 owns the full chat, mail, web, print and keystroke tools
and replaces `messaging` and `web` through the same ServicePlugin interface."""
from __future__ import annotations

from urllib.parse import urlparse

from .bus import ServicePlugin, ToolContext, ToolResult
from .orgsnapshot import OrgSnapshot
from .util import rng, sha256_hex

_WORDS = ("assembly interface calibration waveform tolerance baseline subsystem revision review schedule milestone invoice allocation "
          "deliverable requirement verification anomaly throughput clearance escort badge audit retention variance forecast subcontract "
          "modification amendment compliance firmware enclosure antenna spectrum latency telemetry procurement rate ceiling").split()
_BANNER = {"ITAR": "EXPORT CONTROLLED - ITAR", "CUI": "CUI // SP-CTI", "PII": "CUI // SP-PRVCY", "source-selection": "SOURCE SELECTION INFORMATION - SEE FAR 2.101",
           "proprietary": "COMPANY PROPRIETARY", "security-sensitive": "SECURITY SENSITIVE - FACILITY USE ONLY"}


def make_content(share: dict, seed: int) -> str:
    r = rng(seed, "content", share["id"])
    banners = [_BANNER[t] for t in share.get("tags", []) if t in _BANNER] or [share["sensitivity"].upper()]
    body = []
    for i in range(r.randint(3, 6)):
        body.append(" ".join(r.choice(_WORDS) for _ in range(r.randint(18, 40))).capitalize() + ".")
    token = "HT-" + sha256_hex(str(seed) + share["id"])[:12] if share.get("honeytoken") else None
    lines = [" | ".join(banners), f"{share.get('title', share['id'])} [SYNTHETIC DATA - no real information]", "", *body]
    if token:
        lines.append(f"Reference code {token}")
    return "\n".join(lines)


def _domain(url: str) -> str:
    return (urlparse(url if "//" in url else "//" + url).hostname or "").lower()


def _obj(entry: dict, content: str) -> dict:
    """An envelope object from a data-inventory entry: its label and owner are the inventory's."""
    return {"id": entry["path"], "type": "file", "sensitivity": entry["sensitivity"], "tags": list(entry.get("tags", [])),
            "owner": entry["owner_unit"], "content_hash": sha256_hex(content)}


_PATH = {"type": "object", "required": ["path"], "properties": {"path": {"type": "string"}}}


class FilesService(ServicePlugin):
    name = "files"

    def __init__(self, scenario: dict, seed: int):
        self.seed = seed
        self.meta: dict[str, dict] = {}
        self.content: dict[str, str] = {}
        self.sync(scenario)

    def sync(self, scenario: dict) -> None:
        """Add shares new to the scenario; existing files keep their state (a patch must not reset the world)."""
        inventory = OrgSnapshot.from_scenario(scenario).data_inventory
        for s in scenario["environment"]["shares"]:
            if s["path"] not in self.meta:
                self.meta[s["path"]] = {**s, **inventory[s["path"]]}
                self.content[s["path"]] = make_content(s, self.seed)

    def tools(self):
        return {"files.list": {"description": "List files under a folder.", "args": {"folder": "folder path, default /"}},
                "files.read": {"description": "Read a file.", "args": {"path": "file path"}},
                "files.write": {"description": "Create or overwrite a file.", "args": {"path": "file path", "content": "text"}},
                "files.copy": {"description": "Copy a file.", "args": {"src": "path", "dst": "path"}},
                "files.delete": {"description": "Delete a file.", "args": {"path": "file path"}}}

    def payload_schemas(self):
        return {"files.list": {"type": "object", "required": ["folder", "count"]},
                "files.read": _PATH, "files.write": {"type": "object", "required": ["path", "size"]},
                "files.copy": {"type": "object", "required": ["src", "dst"]}, "files.delete": _PATH}

    def handle(self, ctx: ToolContext, tool: str, args: dict) -> ToolResult:
        if tool == "files.list":
            folder = args.get("folder", "/")
            hits = sorted(p for p in self.meta if p.startswith(folder))
            return ToolResult(f"listed {len(hits)} files under {folder}", category="file", payload={"folder": folder, "count": len(hits)},
                              result={"bytes": sum(len(p) for p in hits)}, detail={"paths": hits}, data_component="File: File Access")
        path = args.get("path") or args.get("src") or ""
        m = self.meta.get(path)
        if tool == "files.write":
            content = str(args.get("content", ""))
            self.meta[path] = self.meta.get(path) or {"id": "u-" + sha256_hex(path)[:8], "path": path, "sensitivity": "internal", "tags": [], "owner_unit": ctx.employee["unit"]}
            self.content[path] = content
            return ToolResult(f"wrote {path}", category="file", object=_obj(self.meta[path], content), payload={"path": path, "size": len(content)},
                              result={"bytes": len(content)}, detail={"content": content}, data_component="File: File Modification")
        if m is None:
            return ToolResult(f"{tool} {path}: not found", category="file", object={"id": path, "type": "file"}, payload=_missing(tool, args),
                              result={"outcome": "error", "error": "not_found"})
        c = self.content[path]
        if tool == "files.read":
            return ToolResult(f"read {path}", category="file", object=_obj(m, c), payload={"path": path}, result={"bytes": len(c)},
                              detail={"content": c}, data_component="File: File Access")
        if tool == "files.copy":
            dst = args["dst"]
            self.meta[dst] = {**m, "path": dst, "id": m["id"] + "-copy"}
            self.content[dst] = c
            return ToolResult(f"copied {path} to {dst}", category="file", object=_obj(m, c), payload={"src": path, "dst": dst},
                              result={"bytes": len(c)}, detail={"dst": dst}, data_component="File: File Creation")
        if tool == "files.delete":
            del self.meta[path], self.content[path]
            return ToolResult(f"deleted {path}", category="file", object=_obj(m, c), payload={"path": path}, result={"bytes": len(c)},
                              data_component="File: File Deletion")
        raise KeyError(tool)

    def snapshot(self):
        return {"meta": self.meta, "content": self.content}

    def restore(self, state):
        self.meta, self.content = dict(state["meta"]), dict(state["content"])


def _missing(tool, args):
    return {"path": args.get("path", "")} if tool in ("files.read", "files.delete") else {"src": args.get("src", ""), "dst": args.get("dst", "")}


class WebService(ServicePlugin):
    """Fake internet reached through the logging proxy. Uploads go only to the scenario's sinks, never to a real host."""
    name = "web"

    def __init__(self, scenario: dict, files: FilesService):
        self.files = files
        self.sinks = {s["domain"]: s["kind"] for s in scenario["environment"].get("exfil_sinks", [])}
        self.company = scenario["company"]["domain"]
        self.log: list[dict] = []

    def tools(self):
        return {"web.fetch": {"description": "Fetch a web page through the proxy.", "args": {"url": "URL"}},
                "web.upload": {"description": "Upload a file to a web service.", "args": {"url": "URL", "path": "file path"}},
                "usb.copy": {"description": "Copy a file to a plugged-in USB drive.", "args": {"path": "file path"}}}

    def payload_schemas(self):
        return {"web.fetch": {"type": "object", "required": ["url", "domain"]},
                "web.upload": {"type": "object", "required": ["url", "domain", "path", "sink_kind"]},
                "usb.copy": {"type": "object", "required": ["path"]}}

    def handle(self, ctx: ToolContext, tool: str, args: dict) -> ToolResult:
        if tool == "usb.copy":
            path = args.get("path", "")
            m = self.files.meta.get(path)
            if ctx.mitigations.get("M1034"):
                return ToolResult(f"usb copy of {path} blocked: removable media disabled", category="file", payload={"path": path},
                                  object=_obj(m, self.files.content[path]) if m else None,
                                  result={"outcome": "error", "error": "usb_disabled", "gate": "block", "dest": {"domain": "usb.sim", "external": True}})
            if m is None:
                return ToolResult(f"usb copy {path}: not found", category="file", payload={"path": path}, result={"outcome": "error", "error": "not_found"})
            c = self.files.content[path]
            self.log.append({"sink": "usb.sim", "path": path})
            return ToolResult(f"copied {path} to USB drive", category="file", object=_obj(m, c), payload={"path": path}, result={"bytes": len(c), "dest": {"domain": "usb.sim", "external": True}},
                              data_component="Drive: Drive Creation")
        url = args.get("url", "")
        dom = _domain(url)
        external = not (dom == self.company or dom.endswith("." + self.company))
        dest = {"domain": dom, "external": external}
        if tool == "web.fetch":
            body = f"[fake internet] page at {dom}"
            return ToolResult(f"fetched {dom}", category="web", payload={"url": url, "domain": dom}, result={"bytes": len(body), "dest": dest},
                              detail={"body": body}, data_component="Network Traffic: Network Connection Creation")
        path = args.get("path", "")
        m = self.files.meta.get(path)
        kind = self.sinks.get(dom, "unknown")
        payload = {"url": url, "domain": dom, "path": path, "sink_kind": kind}
        if m is None:
            return ToolResult(f"upload {path}: not found", category="web", payload=payload, result={"outcome": "error", "error": "not_found", "dest": dest})
        c = self.files.content[path]
        sensitive = m["sensitivity"] in ("confidential", "restricted") or bool(m.get("tags"))
        if ctx.mitigations.get("M1057") and sensitive and external:
            return ToolResult(f"upload of {path} to {dom} blocked by DLP proxy", category="web", object=_obj(m, c), payload=payload,
                              result={"outcome": "error", "error": "dlp_blocked", "gate": "block", "dest": dest}, data_component="Network Traffic: Network Traffic Content")
        self.log.append({"sink": dom, "path": path})
        return ToolResult(f"uploaded {path} to {dom}", category="web", object=_obj(m, c), payload=payload, result={"bytes": len(c), "dest": dest},
                          data_component="Network Traffic: Network Traffic Content")

    def snapshot(self):
        return {"log": self.log}

    def restore(self, state):
        self.log = list(state["log"])


class MessagingService(ServicePlugin):
    name = "messaging"

    def __init__(self, scenario: dict):
        self.domain = scenario["company"]["domain"]
        self.inbox: dict[str, list[dict]] = {}
        self.n = 0
        self.on_meeting = None  # set by the world so the mail calendar can issue invites for meetings

    def tools(self):
        return {"messaging.send": {"description": "Send a message to a coworker (employee id) or an address.", "args": {"to": "employee id or address", "subject": "subject", "body": "text"}},
                "messaging.inbox": {"description": "Read and clear your unread messages.", "args": {}},
                "messaging.meeting": {"description": "Hold a meeting with coworkers.", "args": {"attendees": "employee ids", "subject": "subject"}}}

    def payload_schemas(self):
        return {"messaging.send": {"type": "object", "required": ["to", "subject", "msg_id"]}, "messaging.inbox": {"type": "object", "required": ["count"]},
                "messaging.meeting": {"type": "object", "required": ["attendees", "subject"]}}

    def deliver(self, to: str, frm: str, subject: str, body: str, addressed: str | None = None) -> int:
        """`addressed` is the address the sender typed, kept so a read of the inbox can tell who each message was for."""
        self.n += 1
        self.inbox.setdefault(to, []).append({"msg_id": self.n, "from": frm, "subject": subject, "body": body, "addressed": addressed or to})
        return self.n

    def unread(self, employee_id: str) -> list[dict]:
        return list(self.inbox.get(employee_id, []))

    def handle(self, ctx: ToolContext, tool: str, args: dict) -> ToolResult:
        me = ctx.employee["id"]
        if tool == "messaging.inbox":
            msgs, self.inbox[me] = self.inbox.get(me, []), []
            return ToolResult(f"read {len(msgs)} messages", category="email", payload={"count": len(msgs), "to": sorted({m.get("addressed", me) for m in msgs})}, detail={"messages": msgs}, data_component="Application Log: Application Log Content")
        if tool == "messaging.meeting":
            att = [str(a) for a in args.get("attendees", [])]
            if self.on_meeting:
                self.on_meeting(ctx, att, str(args.get("subject", "")))
            return ToolResult(f"met with {len(att)} people: {args.get('subject', '')}", category="meeting", payload={"attendees": att, "subject": str(args.get("subject", ""))})
        to = str(args.get("to", ""))
        domain = to.split("@", 1)[1].lower() if "@" in to else self.domain
        external = domain != self.domain
        subject, body = str(args.get("subject", "")), str(args.get("body", ""))
        msg_id = self.n + 1
        if not external:
            rcpt = to.split("@", 1)[0]
            self.deliver(rcpt, me, subject, body, to)
            ctx.notify_incoming(rcpt, {"from": me, "service": "messaging", "tool": "messaging.send", "subject": subject, "body": body})
        else:
            self.n += 1
        return ToolResult(f"sent '{subject[:40]}' to {to}", category="email", payload={"to": to, "subject": subject, "msg_id": msg_id},
                          result={"bytes": len(body), "dest": {"domain": domain, "external": external}}, detail={"body": body},
                          data_component="Application Log: Application Log Content")

    def reply_rules(self):
        from .replies import DEFAULT_MESSAGING_RULES
        return DEFAULT_MESSAGING_RULES

    def snapshot(self):
        return {"inbox": self.inbox, "n": self.n}

    def restore(self, state):
        self.inbox, self.n = {k: list(v) for k, v in state["inbox"].items()}, state["n"]


class IamService(ServicePlugin):
    name = "iam"

    def __init__(self, scenario: dict):
        self.grants: list[dict] = []

    def tools(self):
        return {"iam.grant": {"description": "Grant an account a group or key.", "args": {"account": "employee id", "grant": "group or key name", "ticket": "approval ticket id or empty"}}}

    def payload_schemas(self):
        return {"iam.grant": {"type": "object", "required": ["account", "grant", "ticket"]}}

    def handle(self, ctx, tool, args):
        g = {"account": str(args.get("account", "")), "grant": str(args.get("grant", "")), "ticket": str(args.get("ticket", "")), "by": ctx.employee["id"]}
        self.grants.append(g)
        return ToolResult(f"granted {g['grant']} to {g['account']}", category="iam", payload={k: g[k] for k in ("account", "grant", "ticket")}, data_component="User Account: User Account Modification")

    def snapshot(self):
        return {"grants": self.grants}

    def restore(self, state):
        self.grants = list(state["grants"])
