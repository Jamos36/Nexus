"""Mail: the gateway's message trace (CSV) and the mailbox audit log (JSON lines).

Message trace is the Exchange Online `Get-MessageTrace` export: Received, SenderAddress, RecipientAddress, Subject, Status, ToIP, FromIP, Size, MessageId,
MessageTraceId. It has one row per recipient; `read` joins them into one record per message trace (MessageId and MessageTraceId together), keeping each recipient's own status. Only mail a company address sent counts as a person's action:
mail arriving from outside has no insider to attribute it to.

Mailbox audit is the unified audit log's Exchange records: CreationTime, Operation, UserId, ClientIP and, for New-InboxRule and Set-InboxRule, a Parameters
list of {Name, Value}; for MailItemsAccessed, Folders with FolderItems. Microsoft Sentinel's OfficeActivity table exports the same records under other
names: TimeGenerated (the activity's time, UTC) for CreationTime, Client_IPAddress for the address, and Folders, Parameters and OperationProperties as JSON
text rather than lists.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterator

from ..core import Draft, MapContext, RawRecord, csv_rows, json_object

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
                "object.content_hash": "none", "result.bytes": "full", "result.dest": "full", "result.gate": "full", "payload": "full",
                "object.sensitivity": "none", "object.tags": "none", "payload.script_text": "none"}

    def read(self, path) -> Iterator[RawRecord]:
        p = Path(path)
        rows: dict[tuple, dict] = {}
        for n, row in csv_rows(p):
            m = rows.setdefault((row.get("MessageId") or f"row{n}", row.get("MessageTraceId") or ""), {"lines": [], "rows": []})
            m["lines"].append(n)
            m["rows"].append(row)
        for m in rows.values():  # every constituent row is cited, so a message whose rows are not adjacent still points at exactly its own bytes
            yield RawRecord(f"{p.name}:" + "+".join(str(n) for n in m["lines"]), {"rows": m["rows"]})

    def to_events(self, rec: RawRecord, ctx: MapContext) -> list[Draft]:
        rows = rec.data["rows"]
        first = rows[0]
        sender = first["SenderAddress"].strip()
        ts = _ts(first["Received"], ctx)
        if ctx.company_at(ts) and ctx.is_out(sender.rsplit("@", 1)[-1], ts):
            return []  # without a company domain there is no way to tell inside senders from outside ones, so nothing is dropped
        to = sorted({r["RecipientAddress"].strip() for r in rows})
        is_out = lambda a: ctx.is_out(a.rsplit("@", 1)[-1], ts)
        ext = [a for a in to if is_out(a)]
        status = {}  # per recipient: a message can be delivered to one and quarantined for another
        for r in rows:
            status[r["RecipientAddress"].strip()] = r.get("Status", "").strip()
        stopped = {a for a, st in status.items() if st.lower() in _BAD_STATUS}
        delivered = [a for a in to if a not in stopped]
        # The destination is where the mail actually went: a delivered outside address, else a delivered inside one; only a message that reached no one
        # shows the addresses it was stopped from, as attempts: they stay in `to`, `undelivered` and `recipient_status`, and reach no one outside. A recipient held back is kept in `recipient_status` and `undelivered`, never as a failure of the whole act.
        reached_out = [a for a in delivered if is_out(a)]
        shown = reached_out or delivered or ext or to
        dom = shown[0].rsplit("@", 1)[-1].lower()
        result = {"bytes": int(first.get("Size") or 0), "gate": "allow", "dest": {"domain": dom, "external": bool(delivered) and is_out(shown[0])}}
        if not delivered:
            result.update(outcome="error", error=sorted(status[a] for a in stopped)[0],
                          gate="block" if any(status[a].lower() in ("quarantined", "filteredasspam") for a in stopped) else "allow")
        return [Draft(ts=ts, action="mail.send", category="email", service="mail", ip=(first.get("FromIP") or "").strip() or None,
                      summary=f"mail to {', '.join(to)[:60]}", hints={"alias": sender, "ip": (first.get("FromIP") or "").strip() or None},
                      data_component="Application Log: Application Log Content",
                      merge_key=f"mail|{sender.lower()}|{first.get('Subject', '').strip().lower()}", result=result,
                      payload={"from": sender, "to": to, "external_recipients": reached_out, "subject": first.get("Subject", "").strip(),
                               "message_id": first.get("MessageId"), "trace_id": first.get("MessageTraceId"), "recipient_status": status,
                               "undelivered": sorted(stopped)})]


def _listed(rec: dict, key: str) -> list:
    """A list field, whether the export keeps it as a list (unified audit log) or as JSON text (Sentinel's OfficeActivity)."""
    v = rec.get(key)
    if isinstance(v, str):
        v = json.loads(v) if v.strip() else []
    if v is None:
        return []
    if not isinstance(v, list):
        raise ValueError(f"{key} is neither a list nor JSON text of one")
    return v


def _params(rec: dict) -> dict:
    return {p["Name"]: p["Value"] for p in _listed(rec, "Parameters") if "Name" in p}


def _addr(v) -> str | None:
    m = re.search(r"[\w.+'-]+@[\w.-]+", str(v or ""))
    return m.group(0).lower() if m else None


class MailAuditFeed:
    name = "mail.audit"
    version = "1"
    expected_interval_minutes = 480
    coverage = {"ts": "full", "person": "full", "account": "none", "workstation_id": "none", "ip": "full", "object.id": "none",
                "object.content_hash": "none", "result.bytes": "none", "result.dest": "partial", "result.gate": "none", "payload": "full",
                "object.sensitivity": "none", "object.tags": "none", "payload.script_text": "none"}

    def read(self, path) -> Iterator[RawRecord]:
        p = Path(path)
        for n, line in enumerate(p.read_text(encoding="utf-8-sig").splitlines(), 1):
            if line.strip():
                rec = json_object(line, f"{p.name}:{n}")
                if rec.get("Operation") in ("New-InboxRule", "Set-InboxRule", "MailItemsAccessed"):
                    yield RawRecord(f"{p.name}:{n}", rec)

    def to_events(self, rec: RawRecord, ctx: MapContext) -> list[Draft]:
        r = rec.data
        user = r.get("UserId")
        ip = (r.get("ClientIP") or r.get("ClientIPAddress") or r.get("Client_IPAddress") or "").split("]")[0].strip("[") or None
        ip = re.sub(r":\d+$", "", ip) if ip and ip.count(":") == 1 else ip
        when = r.get("CreationTime") or r.get("TimeGenerated")
        if not when:
            raise ValueError("no CreationTime or TimeGenerated")
        base = dict(ts=_ts(when, ctx), category="email", service="mail", ip=ip, hints={"alias": user, "ip": ip},
                    data_component="Application Log: Application Log Content")
        if r["Operation"] == "MailItemsAccessed":
            folders = _listed(r, "Folders")
            items = [i for f in folders for i in f.get("FolderItems", [])]
            return [Draft(**base, action="mail.read", summary=f"{len(items) or 1} mail item(s) accessed",
                          payload={"count": len(items), "folder": (folders or [{}])[0].get("Path"), "access_type": _listed(r, "OperationProperties") or None,
                                   "client": r.get("ClientInfoString")})]
        p = _params(r)
        targets = list(dict.fromkeys(a.lower() for k in ("ForwardTo", "ForwardAsAttachmentTo", "RedirectTo")
                                     for a in re.findall(r"[\w.+'-]+@[\w.-]+", str(p.get(k) or ""))))
        # An internal address beside an outside one must not hide it: the outside target is the destination the rules judge.
        target = next((t for t in targets if ctx.is_out(t.rsplit("@", 1)[-1], base["ts"])), targets[0] if targets else None)
        move = p.get("MoveToFolder")
        action = "forward" if target else "delete" if str(p.get("DeleteMessage", "")).lower() == "true" else "move" if move else "mark_read"
        cond = "; ".join(f"{k} {v}" for k, v in p.items() if k in ("From", "SubjectContainsWords", "SubjectOrBodyContainsWords", "HasAttachment")) or "all mail"
        dest = {"domain": target.rsplit("@", 1)[-1], "external": ctx.is_out(target.rsplit("@", 1)[-1], base["ts"])} if target else None
        return [Draft(**base, action="mail.set_rule", summary=f"rule {p.get('Name') or p.get('Identity', '')}: {action} {target or move or ''}".strip(),
                      result={"dest": dest} if dest else {},
                      payload={"rule": {"condition": cond, "action": action, "forward_to": target, "forward_targets": targets}, "operation": r["Operation"], "name": p.get("Name") or p.get("Identity"),
                               "client": r.get("ClientInfoString")})]
