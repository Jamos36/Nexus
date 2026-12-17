"""Mail: the gateway's message trace (CSV) and the mailbox audit log (JSON lines).

Message trace is the Exchange Online `Get-MessageTrace` export: Received, SenderAddress, RecipientAddress, Subject, Status, ToIP, FromIP, Size, MessageId,
MessageTraceId. It has one row per recipient; `read` joins them into one record per message. Only mail a company address sent counts as a person's action:
mail arriving from outside has no insider to attribute it to.

Mailbox audit is the unified audit log's Exchange records: CreationTime, Operation, UserId, ClientIP and, for New-InboxRule and Set-InboxRule, a Parameters
list of {Name, Value}; for MailItemsAccessed, Folders with FolderItems.
"""
from __future__ import annotations

import csv
import json
import re
from pathlib import Path
from typing import Iterator

from ..core import Draft, MapContext, RawRecord, external

_BAD_STATUS = {"failed", "filteredasspam", "quarantined", "pending"}


def _ts(v: str, ctx: MapContext) -> str:
    s = v.strip().replace("T", " ")
    zoned = s.endswith("Z")
    s = s.rstrip("Z")
    fmt = "%Y-%m-%d %H:%M:%S"
    if "." in s:
        head, frac = s.split(".", 1)
        s, fmt = f"{head}.{frac[:6]}", fmt + ".%f"
    return ctx.to_utc(s, fmt, "UTC" if zoned else ctx.tz)


class MailTraceFeed:
    name = "mail.trace"
    version = "1"
    expected_interval_minutes = 240
    coverage = {"ts": "full", "person": "full", "account": "none", "workstation_id": "none", "ip": "full", "object.id": "none",
                "object.content_hash": "none", "result.bytes": "full", "result.dest": "full", "result.gate": "full", "payload": "full"}

    def read(self, path) -> Iterator[RawRecord]:
        p = Path(path)
        rows: dict[str, dict] = {}
        with open(p, newline="", encoding="utf-8-sig") as fh:
            for n, row in enumerate(csv.DictReader(fh), 2):
                mid = row.get("MessageId") or f"row{n}"
                m = rows.setdefault(mid, {"first": n, "rows": []})
                m["rows"].append(row)
        for mid, m in rows.items():
            yield RawRecord(f"{p.name}:{m['first']}" if len(m["rows"]) == 1 else f"{p.name}:{m['first']}+{len(m['rows'])-1}more", {"rows": m["rows"]})

    def to_events(self, rec: RawRecord, ctx: MapContext) -> list[Draft]:
        rows = rec.data["rows"]
        first = rows[0]
        sender = first["SenderAddress"].strip()
        if ctx.company_domain and external(sender.rsplit("@", 1)[-1], ctx.company_domain):
            return []
        to = sorted({r["RecipientAddress"].strip() for r in rows})
        ext = [a for a in to if external(a.rsplit("@", 1)[-1], ctx.company_domain)] if ctx.company_domain else []
        statuses = {r.get("Status", "").strip().lower() for r in rows}
        bad = statuses & _BAD_STATUS
        dom = (ext[0] if ext else to[0]).rsplit("@", 1)[-1].lower()
        # A delivered message passed every gate; a quarantined or spam-filtered one was stopped.
        result = {"bytes": int(first.get("Size") or 0), "gate": "allow", "dest": {"domain": dom, "external": bool(ext)}}
        if bad:
            result.update(outcome="error", error=sorted(bad)[0], gate="block" if "quarantined" in bad or "filteredasspam" in bad else "allow")
        return [Draft(ts=_ts(first["Received"], ctx), action="mail.send", category="email", service="mail", ip=(first.get("FromIP") or "").strip() or None,
                      summary=f"mail to {', '.join(to)[:60]}", hints={"alias": sender, "ip": (first.get("FromIP") or "").strip() or None},
                      data_component="Application Log: Application Log Content",
                      merge_key=f"mail|{sender.lower()}|{first.get('Subject', '').strip().lower()}", result=result,
                      payload={"from": sender, "to": to, "external_recipients": ext, "subject": first.get("Subject", "").strip(),
                               "message_id": first.get("MessageId"), "status": sorted(statuses)})]


def _params(rec: dict) -> dict:
    return {p["Name"]: p["Value"] for p in rec.get("Parameters", []) if "Name" in p}


def _addr(v) -> str | None:
    m = re.search(r"[\w.+'-]+@[\w.-]+", str(v or ""))
    return m.group(0).lower() if m else None


class MailAuditFeed:
    name = "mail.audit"
    version = "1"
    expected_interval_minutes = 480
    coverage = {"ts": "full", "person": "full", "account": "none", "workstation_id": "none", "ip": "full", "object.id": "none",
                "object.content_hash": "none", "result.bytes": "none", "result.dest": "partial", "result.gate": "none", "payload": "full"}

    def read(self, path) -> Iterator[RawRecord]:
        p = Path(path)
        for n, line in enumerate(p.read_text(encoding="utf-8-sig").splitlines(), 1):
            if line.strip():
                rec = json.loads(line)
                if rec.get("Operation") in ("New-InboxRule", "Set-InboxRule", "MailItemsAccessed"):
                    yield RawRecord(f"{p.name}:{n}", rec)

    def to_events(self, rec: RawRecord, ctx: MapContext) -> list[Draft]:
        r = rec.data
        user, ip = r.get("UserId"), (r.get("ClientIP") or r.get("ClientIPAddress") or "").split("]")[0].strip("[") or None
        ip = re.sub(r":\d+$", "", ip) if ip and ip.count(":") == 1 else ip
        base = dict(ts=_ts(r["CreationTime"], ctx), category="email", service="mail", ip=ip, hints={"alias": user, "ip": ip},
                    data_component="Application Log: Application Log Content")
        if r["Operation"] == "MailItemsAccessed":
            items = [i for f in r.get("Folders", []) for i in f.get("FolderItems", [])]
            return [Draft(**base, action="mail.read", summary=f"{len(items) or 1} mail item(s) accessed",
                          payload={"count": len(items), "folder": (r.get("Folders") or [{}])[0].get("Path"), "access_type": r.get("OperationProperties"),
                                   "client": r.get("ClientInfoString")})]
        p = _params(r)
        target = _addr(p.get("ForwardTo") or p.get("ForwardAsAttachmentTo") or p.get("RedirectTo"))
        move = p.get("MoveToFolder")
        action = "forward" if target else "delete" if str(p.get("DeleteMessage", "")).lower() == "true" else "move" if move else "mark_read"
        cond = "; ".join(f"{k} {v}" for k, v in p.items() if k in ("From", "SubjectContainsWords", "SubjectOrBodyContainsWords", "HasAttachment")) or "all mail"
        dest = {"domain": target.rsplit("@", 1)[-1], "external": external(target.rsplit("@", 1)[-1], ctx.company_domain)} if target else None
        return [Draft(**base, action="mail.set_rule", summary=f"rule {p.get('Name') or p.get('Identity', '')}: {action} {target or move or ''}".strip(),
                      result={"dest": dest} if dest else {},
                      payload={"rule": {"condition": cond, "action": action, "forward_to": target}, "operation": r["Operation"], "name": p.get("Name") or p.get("Identity"),
                               "client": r.get("ClientInfoString")})]
