"""Web proxy access logs (Squid native format), DLP events (JSON lines) and badge readers (PACS, CSV).

Squid native: `time elapsed client code/status bytes method URL user hierarchy/peer type`, time in epoch seconds. `bytes` is the response size, so it
is kept as `response_bytes` and an upload's own size stays unknown; a request for a site the proxy denied (`TCP_DENIED`) is a blocked event.

DLP events: one JSON object per line with time, user, device, channel (email, web, usb, print, cloud), action (allowed, warned, blocked, overridden), policy,
file_path, file_hash, label, tags, destination and size. They name the file and label the policy saw, which no other feed carries.

PACS: time, card_number, cardholder, reader, door, direction, result (granted, denied, forced, held), times in the site's local zone (`FeedInput.tz`).
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Iterator

from .windows import _hk
from ..core import SEARCH_WORDS, Draft, MapContext, RawRecord, csv_rows, epoch_ms, json_object, split_query

_DOWNLOAD = re.compile(r"\.(?:zip|7z|rar|exe|msi|pdf|docx?|xlsx?|pptx?|csv|iso)(?:\?|$)", re.I)


def _base(path: str | None) -> str:
    return (path or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _host(url: str) -> str | None:
    m = re.match(r"^(?:[a-z]+://)?(?:[^/@]*@)?(\[[^\]]+\]|[^/:?#\s]+)", url, re.I)
    return m.group(1).lower() if m else None


class ProxyFeed:
    name = "proxy.access"
    version = "1"
    expected_interval_minutes = 120
    coverage = {"ts": "full", "person": "full", "account": "partial", "workstation_id": "none", "ip": "full", "object.id": "none",
                "object.content_hash": "none", "result.bytes": "none", "result.dest": "full", "result.gate": "full", "payload": "full",
                "object.sensitivity": "none", "object.tags": "none", "payload.script_text": "none"}

    def read(self, path) -> Iterator[RawRecord]:
        p = Path(path)
        for n, line in enumerate(p.read_text(encoding="utf-8-sig").splitlines(), 1):
            f = line.split()
            if len(f) >= 7 and re.match(r"^\d+(\.\d+)?$", f[0]):
                yield RawRecord(f"{p.name}:{n}", {"time": f[0], "elapsed": f[1], "client": f[2], "code": f[3], "bytes": f[4], "method": f[5], "url": f[6],
                                                  "user": f[7] if len(f) > 7 else "-"})

    def to_events(self, rec: RawRecord, ctx: MapContext) -> list[Draft]:
        r = rec.data
        code, _, status = r["code"].partition("/")
        host = _host(r["url"])
        user = None if r["user"] in ("-", "") else r["user"]
        denied = "DENIED" in code or status in ("403", "407")
        method, search = r["method"].upper(), SEARCH_WORDS.search(r["url"])
        # The proxy sees a method and a URL, not what was sent: a POST is a form submission, a PUT or PATCH an upload, and a GET a page, a search or a download.
        action = ("web.upload_file" if method in ("PUT", "PATCH") else "web.submit_form" if method == "POST" else "web.search" if search
                  else "web.download" if _DOWNLOAD.search(r["url"]) else "web.open_page")
        sends = method in ("POST", "PUT", "PATCH")
        ok = status.isdigit() and int(status) < 400
        ts = epoch_ms(r["time"])
        result = {"gate": "block" if denied else "allow", "dest": {"domain": host, "external": ctx.is_out(host, ts)}}
        if not ok:
            result.update(outcome="error", error=f"http_{status}" if status.isdigit() and status != "000" else code)
        url, query = split_query(r["url"])
        return [Draft(ts=ts, action=action, category="web", service="web", ip=r["client"],
                      account=user.rsplit("\\", 1)[-1].lower() if user else None, hints={"account": user, "ip": r["client"]},
                      summary=f"{r['method']} {url[:80]}", data_component="Network Traffic: Network Connection Creation",
                      result=result, merge_key=f"xfer|{host}" if sends else None,
                      payload={"url": url, **query, "domain": host, "method": r["method"], "status": status, "cache_code": code,
                               "response_bytes": int(r["bytes"]), **({"query": search.group(1)} if action == "web.search" else {})})]


_CHANNELS = {"email": ("mail.send", "mail", "email"), "web": ("web.upload", "web", "web"), "usb": ("usb.copy", "web", "file"),
             "print": ("print.print_document", "print", "print"), "cloud": ("cloud.share", "cloud", "file")}
_GATES = {"allowed": "allow", "warned": "warn", "blocked": "block", "overridden": "override", "escalated": "escalate"}
_LABELS = {"public": "public", "internal": "internal", "confidential": "confidential", "restricted": "restricted", "secret": "restricted",
           "cui": "restricted", "itar": "restricted", "proprietary": "confidential"}


class DlpFeed:
    name = "dlp.events"
    version = "1"
    expected_interval_minutes = None  # a DLP product writes only when a policy matches
    coverage = {"ts": "full", "person": "full", "account": "full", "workstation_id": "full", "ip": "none", "object.id": "full",
                "object.content_hash": "partial", "result.bytes": "partial", "result.dest": "partial", "result.gate": "full", "payload": "full",
                "object.sensitivity": "full", "object.tags": "partial", "payload.script_text": "none"}

    def read(self, path) -> Iterator[RawRecord]:
        p = Path(path)
        for n, line in enumerate(p.read_text(encoding="utf-8-sig").splitlines(), 1):
            if line.strip():
                yield RawRecord(f"{p.name}:{n}", json_object(line, f"{p.name}:{n}"))

    def to_events(self, rec: RawRecord, ctx: MapContext) -> list[Draft]:
        r = rec.data
        if r["channel"] not in _CHANNELS:
            return []
        action, service, category = _CHANNELS[r["channel"]]
        ts = r["time"].replace("T", " ").rstrip("Z")
        ts = ctx.to_utc(ts if "." in ts else ts + ".000", "%Y-%m-%d %H:%M:%S.%f", "UTC" if r["time"].endswith("Z") else ctx.tz)
        label = str(r.get("label") or "").lower()
        tags = [t for t in r.get("tags", [])]
        if label and label not in _LABELS:
            tags.append(label.upper())
        path, host = r["file_path"], r.get("device")
        dest = r.get("destination")
        key = {"usb": f"usbcopy|{_hk(host)}|{path.lower()}", "web": f"upload|{_hk(host)}|{_base(path)}",
               "print": f"print|{_hk(host)}|{_base(path)}"}.get(r["channel"])
        alt = [f"xfer|{dest.lower()}"] if r["channel"] == "web" and dest else []  # the proxy saw the same upload as a request to the destination
        if r["channel"] == "email" and r.get("subject"):
            key = f"mail|{(r.get('sender') or '').lower()}|{r['subject'].lower()}"
        return [Draft(ts=ts, action=action, category=category, service=service, workstation_id=host, account=r["user"].rsplit("\\", 1)[-1].lower(),
                      hints={"account": r["user"], "device": host}, summary=f"{r['channel']} {r['action']} by policy {r.get('policy')}: {path.rsplit(chr(92), 1)[-1]}",
                      data_component="File: File Access", merge_key=key, alt_keys=alt,
                      object={"id": path, "type": "file", "content_hash": r.get("file_hash"), "sensitivity": _LABELS.get(label), "tags": tags},
                      result={"gate": _GATES[r["action"]], **({"bytes": int(r["size"])} if r.get("size") is not None else {}),
                              **({"dest": {"domain": dest, "external": ctx.is_out(dest, ts)}} if dest else {})},
                      payload={"policy": r.get("policy"), "channel": r["channel"], "path": path, "label": r.get("label"), "dlp_action": r["action"]})]


class PacsFeed:
    name = "pacs.badge"
    version = "1"
    expected_interval_minutes = None  # a door reader records only a swipe
    coverage = {"ts": "full", "person": "full", "account": "none", "workstation_id": "none", "ip": "none", "object.id": "full",
                "object.content_hash": "none", "result.bytes": "none", "result.dest": "none", "result.gate": "full", "payload": "full",
                "object.sensitivity": "none", "object.tags": "none", "payload.script_text": "none"}

    def read(self, path) -> Iterator[RawRecord]:
        p = Path(path)
        for n, row in csv_rows(p):
            yield RawRecord(f"{p.name}:{n}", {k.strip(): (v or "").strip() for k, v in row.items() if k})

    def to_events(self, rec: RawRecord, ctx: MapContext) -> list[Draft]:
        r = rec.data
        s = r["time"].replace("T", " ").rstrip("Z")
        ts = ctx.to_utc(s if "." in s else s + ".000", "%Y-%m-%d %H:%M:%S.%f", "UTC" if r["time"].endswith("Z") else ctx.tz)
        res = r["result"].lower()
        denied = res in ("denied", "forced", "held")
        return [Draft(ts=ts, action="badge.swipe", category="physical", service="pacs", hints={"badge": r["card_number"]},
                      summary=f"{r.get('direction') or 'swipe'} at {r['door']} {res}", object={"id": r["door"], "type": "door"},
                      result={"gate": "block" if res == "denied" else "allow", **({"outcome": "error", "error": res} if denied else {})},
                      payload={"reader": r.get("reader"), "door": r["door"], "direction": r.get("direction"), "result": res, "cardholder": r.get("cardholder")})]
