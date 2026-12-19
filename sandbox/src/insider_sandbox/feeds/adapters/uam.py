"""User activity monitoring export (Teramind-style SIEM output) as CEF lines or as JSON lines.

Every event carries `tmAgent` (user@computer), `tmComputer`, `tmAgentIp` and `wTime`. What else it carries depends on its type, named by `tmType`
(JSON) or by the CEF header's name field: Email, Web, Search, File, Flash disk, Clipboard, Console, Print, Behavior rule. The tm* names beyond the
four above are this adapter's reading of the product's documented event fields; a vendor that names them differently needs only the FIELDS table changed.

CEF: `CEF:0|vendor|product|version|signature|name|severity|key=value key=value ...`; in the header `\\|` and `\\\\` are escapes, in values `\\=`, `\\\\` and
`\\n`. A value may hold spaces; a new key starts at the next ` word=`.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Iterator

from ...util import sha256_hex
from ..core import Draft, MapContext, RawRecord, epoch_ms, json_object, split_query
from .windows import _hk, _norm_cmd

FIELDS = {"agent": "tmAgent", "computer": "tmComputer", "ip": "tmAgentIp", "time": "wTime", "type": "tmType", "from": "tmFrom", "to": "tmTo", "cc": "tmCC",
          "bcc": "tmBCC", "subject": "tmSubject", "size": "tmSize", "attachments": "tmAttachment", "url": "tmUrl", "title": "tmTitle",
          "phrase": "tmSearchPhrase", "operation": "tmOperation", "file": "tmFileName", "via": "tmVia", "drive": "tmDrive", "command": "tmCommand",
          "pid": "tmPid", "document": "tmDocument", "printer": "tmPrinter", "pages": "tmPages", "copies": "tmCopies", "rule_id": "tmRuleId",
          "rule_name": "tmRuleName", "text": "tmText", "app": "tmApp", "target": "tmTarget"}
_CEF_KEY = re.compile(r"(?:(?<=\s)|^)([A-Za-z][A-Za-z0-9_.]*)=")


def parse_cef(line: str) -> dict:
    """A CEF line as a dict: the header's fields under `_vendor`, `_product`, `_version`, `_signature`, `_name`, `_severity` and the extension's keys."""
    parts, cur, esc = [], [], False
    for i, ch in enumerate(line):
        if esc:
            cur.append(ch)
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == "|" and len(parts) < 7:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        if len(parts) == 7:
            ext = line[i + 1:]
            break
    else:
        raise ValueError("not a CEF line")
    if not parts[0].startswith("CEF:"):
        raise ValueError("not a CEF line")
    out = dict(zip(("_cef", "_vendor", "_product", "_version", "_signature", "_name", "_severity"), parts))
    marks = list(_CEF_KEY.finditer(ext))
    for a, b in zip(marks, [*marks[1:], None]):
        val = ext[a.end():b.start() if b else len(ext)].strip()
        out[a.group(1)] = re.sub(r"\\(=|\\)", r"\1", val.replace("\\n", "\n"))
    return out


def _split_addrs(v) -> list[str]:
    if isinstance(v, list):
        return [x.strip() for x in v if x and x.strip()]
    return [x.strip() for x in re.split(r"[;,]", v or "") if x.strip()]


def _int(v) -> int | None:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return None


class _Uam:
    version = "1"
    expected_interval_minutes = 120
    coverage = {"ts": "full", "person": "full", "account": "full", "workstation_id": "full", "ip": "full", "object.id": "partial",
                "object.content_hash": "none", "result.bytes": "partial", "result.dest": "partial", "result.gate": "none", "payload": "full",
                "object.sensitivity": "none", "object.tags": "none", "payload.script_text": "none"}

    def to_events(self, rec: RawRecord, ctx: MapContext) -> list[Draft]:
        r = rec.data
        g = lambda k: r.get(FIELDS[k]) if r.get(FIELDS[k]) not in (None, "") else None  # noqa: E731
        agent = g("agent") or ""
        user, _, at_host = agent.partition("@")
        host = g("computer") or at_host or None
        kind = (g("type") or r.get("_name") or "").strip().lower()
        ts = self._time(g("time") if g("time") is not None else r.get("rt"), ctx)
        base = dict(ts=ts, workstation_id=host, ip=g("ip"), account=user.lower() or None,
                    hints={"user_host": agent or None, "account": user or None, "device": host})
        if "mail" in kind:
            return [self._email(base, r, g, ctx)]
        if re.search(r"\b(?:im|chat|instant)", kind):
            return [self._chat(base, g, ctx)]
        if "search" in kind:
            return [Draft(**base, service="web", category="web", action="web.search", summary=f"searched for {g('phrase')}",
                          payload={"query": g("phrase"), "app": g("app")})]
        if "web" in kind:
            return [self._web(base, g, ctx)]
        if "file" in kind:
            return [self._file(base, g)]
        if "flash" in kind or "usb" in kind:
            if (g("operation") or "insert").lower() not in ("insert", "inserted", "connect", "connected"):
                return []
            return [Draft(**base, service="endpoint", category="device", action="endpoint.removable_mount", summary=f"removable drive {g('drive') or ''} connected",
                          data_component="Drive: Drive Creation", merge_key=f"mount|{_hk(host)}", payload={"drive": g("drive")})]
        if "clipboard" in kind:
            text = g("text")
            return [Draft(**base, service="endpoint", category="other", action="endpoint.clipboard", summary="clipboard set",
                          data_component="Process: OS API Execution",
                          payload={"origin": g("app"), "target": g("target"), "content_hash": f"SHA256={sha256_hex(text).upper()}" if text else None,
                                   "size": len(text.encode("utf-8")) if text else None, "text": text})]
        if "console" in kind:
            cmd = (g("command") or "").strip()
            exe = (re.match(r'\s*"([^"]+)"', cmd) or re.match(r"\s*(\S+)", cmd) or [None, ""])[1]  # the profiler reads the image to tell an interpreter from other programs
            return [Draft(**base, service="endpoint", category="command", action="endpoint.process_start", summary=f"ran {cmd[:60]}",
                          data_component="Process: Process Creation", merge_key=f"proc|{_hk(host)}|{_norm_cmd(cmd)}",
                          payload={"image": exe, "command_line": cmd, "pid": _int(g("pid")), "app": g("app")})]
        if "print" in kind:
            return [Draft(**base, service="print", category="print", action="print.print_document", summary=f"printed {g('document')}",
                          object={"id": g("document"), "type": "document"} if g("document") else {},
                          merge_key=f"print|{_hk(host)}|{(g('document') or '').lower()}",
                          payload={"document": {"name": g("document")}, "printer_id": g("printer"), "pages": _int(g("pages")), "copies": _int(g("copies"))})]
        if "rule" in kind or "behavior" in kind:
            return [Draft(**base, service="uam", category="other", action="uam.rule_hit", summary=f"rule {g('rule_name')} matched", lane="findings",
                          payload={"rule_id": g("rule_id"), "rule_name": g("rule_name")})]
        if re.search(r"\b(?:un)?lock|\bsleep|\bhibernat|\bwake|\bresume|\bsession", kind):
            # Whether the machine was in use is context for a workday, not something the person did, so it never reaches the activity stream.
            state = (g("operation") or kind).strip().lower()
            return [Draft(**base, service="endpoint", category="other", action="endpoint.session_state", summary=f"workstation {state}", lane="session",
                          payload={"state": state, "kind": kind})]
        return []

    @staticmethod
    def _time(v, ctx: MapContext) -> str:
        if isinstance(v, (int, float)) or re.fullmatch(r"\d{10}(\.\d+)?|\d{13}", str(v)):
            return epoch_ms(v, "ms" if len(str(v).split(".")[0]) >= 13 else "s")
        s = str(v).replace("T", " ")
        zoned = s.endswith("Z")
        s = s.rstrip("Z")
        fmt = "%Y-%m-%d %H:%M:%S.%f" if "." in s else "%Y-%m-%d %H:%M:%S"
        if "." in s:
            head, frac = s.split(".", 1)
            s = f"{head}.{frac[:6]}"
        return ctx.to_utc(s, fmt, "UTC" if zoned else ctx.tz)

    @staticmethod
    def _email(base, r, g, ctx) -> Draft:
        to, cc, bcc = _split_addrs(g("to")), _split_addrs(g("cc")), _split_addrs(g("bcc"))
        sender = (g("from") or "").strip()
        ext = [a for a in [*to, *cc, *bcc] if ctx.is_out(a.rsplit("@", 1)[-1], base["ts"])]
        atts = [{"name": a} for a in _split_addrs(g("attachments"))]
        dom = ext[0].rsplit("@", 1)[-1].lower() if ext else (ctx.company_at(base["ts"]) or None)
        subject = g("subject")
        base = {**base, "hints": {**base["hints"], "alias": sender or None}}
        return Draft(**base, service="mail", category="email", action="mail.send", summary=f"mail to {', '.join(to)[:60]}",
                     data_component="Application Log: Application Log Content", merge_key=f"mail|{sender.lower()}|{(subject or '').lower()}",
                     result={"bytes": _int(g("size")), "dest": {"domain": dom, "external": bool(ext)}} if dom else {"bytes": _int(g("size"))},
                     payload={"from": sender, "to": to, "cc": cc, "bcc": bcc, "external_recipients": ext, "subject": subject, "attachments": atts,
                              "client": r.get("tmClient")})

    @staticmethod
    def _chat(base, g, ctx) -> Draft:
        to = _split_addrs(g("to"))
        # The detectors read a chat's reach from `members`, where only an outside person appears as an address (the others are employee ids), and from
        # `result.dest`; `to` alone leaves an outside recipient invisible to them. The inside recipients stay in `to`.
        members = [a for a in to if "@" in a and ctx.is_out(a.rsplit("@", 1)[-1], base["ts"])]
        dom = members[0].rsplit("@", 1)[-1].lower() if members else None
        return Draft(**base, service="chat", category="chat", action="chat.post", summary=f"message to {g('to') or 'a chat'}",
                     result={"dest": {"domain": dom, "external": True}} if dom else {},
                     payload={"text": g("text"), "to": to, "members": members, "from": base["account"], "app": g("app")})

    @staticmethod
    def _web(base, g, ctx) -> Draft:
        url, query = split_query(g("url") or "")
        m = re.match(r"^[a-z]+://([^/:?#]+)", url, re.I)
        dom = m.group(1).lower() if m else None
        return Draft(**base, service="web", category="web", action="web.open_page", summary=f"opened {url[:80]}",
                     data_component="Network Traffic: Network Connection Creation",
                     result={"dest": {"domain": dom, "external": ctx.is_out(dom, base["ts"])}} if dom else {},
                     payload={"url": url, **query, "domain": dom, "page_title": g("title")})

    @staticmethod
    def _file(base, g) -> Draft:
        op, via, name = (g("operation") or "").lower(), (g("via") or "").lower(), g("file")
        size = _int(g("size"))
        host = base["workstation_id"]
        category = "file"
        if "upload" in op:
            action, service, key = "web.upload", "web", f"upload|{_hk(host)}|{(name or '').replace('/', chr(92)).rsplit(chr(92), 1)[-1].lower()}"
        elif "usb" in via or "removable" in via or "flash" in via:
            action, service, key = "usb.copy", "web", f"usbcopy|{_hk(host)}|{(name or '').lower()}"
        else:
            action, service, category = {"read": "files.read", "open": "files.read", "delete": "files.delete", "copy": "files.copy"}.get(op, "files.write"), "files", "file"
            if "download" in op:
                action, service, category = "web.download", "web", "web"  # a download is the web's act whatever the file's own category
            key = None
        return Draft(**base, service=service, category=category, action=action, summary=f"{op or 'accessed'} {name}", merge_key=key,
                     data_component="File: File Access", object={"id": name, "type": "file"} if name else {},
                     result={"bytes": size} if size is not None else {}, payload={"path": name, "operation": op, "via": via or None})


class UamJsonFeed(_Uam):
    name = "uam.json"

    def read(self, path) -> Iterator[RawRecord]:
        p = Path(path)
        for n, line in enumerate(p.read_text(encoding="utf-8-sig").splitlines(), 1):
            if line.strip():
                yield RawRecord(f"{p.name}:{n}", json_object(line, f"{p.name}:{n}"))


class UamCefFeed(_Uam):
    name = "uam.cef"

    def read(self, path) -> Iterator[RawRecord]:
        p = Path(path)
        for n, line in enumerate(p.read_text(encoding="utf-8-sig").splitlines(), 1):
            if line.startswith("CEF:"):
                yield RawRecord(f"{p.name}:{n}", parse_cef(line))
