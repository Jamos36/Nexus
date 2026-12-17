"""CERT Insider Threat Test Dataset r4.2 (Carnegie Mellon SEI; ExactData synthetic scenarios): logon, device, email, file and http CSVs.

Columns (a header row, dates `MM/DD/YYYY HH:MM:SS` in the company's local time, so give the input's zone):
    logon.csv   id, date, user, pc, activity                       Logon or Logoff
    device.csv  id, date, user, pc, file_tree, activity            Connect or Disconnect (a removable drive); only Connect is an act
    email.csv   id, date, user, pc, to, cc, bcc, from, size, attachments, content
    file.csv    id, date, user, pc, filename, content              a file copied to removable media
    http.csv    id, date, user, pc, url, content                   a page visited
`read` takes one of these files, or a folder holding them. A person is the `user` id (ACM2278), which an HR file's `account` column must carry.
"""
from __future__ import annotations

from pathlib import Path
from typing import Iterator

from ..core import Draft, MapContext, RawRecord, csv_rows, split_query
from .network import _host

KINDS = ("logon", "device", "email", "file", "http")
_FMT = "%m/%d/%Y %H:%M:%S"


class CertFeed:
    name = "cert.r42"
    version = "1"
    expected_interval_minutes = None  # the dataset is sparse by construction; a quiet hour is normal
    coverage = {"ts": "full", "person": "full", "account": "full", "workstation_id": "full", "ip": "none", "object.id": "partial",
                "object.content_hash": "none", "result.bytes": "partial", "result.dest": "partial", "result.gate": "none", "payload": "full",
                "object.sensitivity": "none", "object.tags": "none", "payload.script_text": "none"}

    def read(self, path) -> Iterator[RawRecord]:
        p = Path(path)
        files = [p / f"{k}.csv" for k in KINDS if (p / f"{k}.csv").exists()] if p.is_dir() else [p]
        if not files:
            raise ValueError(f"{p} holds none of {', '.join(k + '.csv' for k in KINDS)}")
        for f in files:
            kind = f.stem.lower()
            if kind not in KINDS:
                raise ValueError(f"{f.name}: CERT r4.2 files are logon, device, email, file and http")
            for n, row in csv_rows(f):
                yield RawRecord(f"{f.name}:{n}", {"_kind": kind, **row})

    def to_events(self, rec: RawRecord, ctx: MapContext) -> list[Draft]:
        r, kind = rec.data, rec.data["_kind"]
        base = dict(ts=ctx.to_utc(r["date"], _FMT), workstation_id=r["pc"], account=r["user"].lower(), hints={"account": r["user"], "device": r["pc"]})
        if kind == "logon":
            on = r["activity"].strip().lower() == "logon"
            return [Draft(**base, action="logon" if on else "logoff", category="logon", service="auth", summary=f"{r['user']} {r['activity'].lower()} {r['pc']}",
                          payload={"method": "interactive"})]
        if kind == "device":
            if r["activity"].strip().lower() != "connect":
                return []
            return [Draft(**base, action="endpoint.removable_mount", category="device", service="endpoint", summary=f"removable drive connected to {r['pc']}",
                          payload={"file_tree": r.get("file_tree")})]
        if kind == "email":
            to, cc, bcc = ([a.strip() for a in (r.get(k) or "").split(";") if a.strip()] for k in ("to", "cc", "bcc"))
            ext = [a for a in [*to, *cc, *bcc] if ctx.is_out(a.rsplit("@", 1)[-1], base["ts"])]
            dom = (ext[0] if ext else (to or [r["from"]])[0]).rsplit("@", 1)[-1].lower()
            sender = r["from"].strip()
            base["hints"] = {**base["hints"], "alias": sender}
            return [Draft(**base, action="mail.send", category="email", service="mail", summary=f"mail to {', '.join(to)[:60]}",
                          merge_key=f"mail|{sender.lower()}|", result={"bytes": int(r["size"]), "dest": {"domain": dom, "external": bool(ext)}},
                          payload={"from": sender, "to": to, "cc": cc, "bcc": bcc, "external_recipients": ext,
                                   "attachments": [{"name": a} for a in (r.get("attachments") or "").split(";") if a.strip()]})]
        if kind == "file":
            return [Draft(**base, action="usb.copy", category="file", service="web", summary=f"copied {r['filename']} to removable media",
                          object={"id": r["filename"], "type": "file"}, payload={"path": r["filename"]})]
        url, query = split_query(r["url"])
        host = _host(url)
        return [Draft(**base, action="web.open_page", category="web", service="web", summary=f"opened {url[:80]}",
                      result={"dest": {"domain": host, "external": ctx.is_out(host, base["ts"])}} if host else {}, payload={"url": url, **query, "domain": host})]
