"""Workplace-tool contract (SCR-18 part 1): payload schemas for chat, mail, web and print and for the endpoint sensor's rows, the layer each payload
field belongs to, the monitored defender view, the typed-text view, the SCR-17 figure-4 coverage list and the CERT-style exports.

Chat, mail, web and print plug-ins (parts 2-5) build their tools against this module and register `PAYLOAD_SCHEMAS[...]` with the bus.
Nothing here keeps a clock or a second copy of typed text: every view is derived from events.
"""
from __future__ import annotations

import csv
import io
import re
from datetime import datetime

from . import seal as _seal
from .envelope import defender_view
from .observed import drop_private, is_observed, to_observed

# ---- layers ----------------------------------------------------------------------------------------
# metadata: who, when, where, how big. content: text a person wrote or read. endpoint: what the workstation saw (draft state).
METADATA, CONTENT, ENDPOINT = "metadata", "content", "endpoint"
LAYERS = (METADATA, CONTENT, ENDPOINT)

_s = {"type": "string"}
_ns = {"type": ["string", "null"]}
_int = {"type": "integer", "minimum": 0}
_strs = {"type": "array", "items": _s}
_label = _ns  # a sensitivity label such as CUI, owned by the scenario; tools carry it and never invent one
FILE = {"type": "object", "additionalProperties": False, "required": ["name", "size", "label", "content_hash"],
        "properties": {"name": _s, "size": _int, "label": _label, "content_hash": _s}}
_FILE_OPT = {"anyOf": [FILE, {"type": "null"}]}
DOCUMENT = {"type": "object", "additionalProperties": False, "required": ["name", "source", "label", "content_hash"],
            "properties": {"name": _s, "source": _ns, "label": _label, "content_hash": _s}}
PRODUCTS = ["teams", "slack", "skype"]
SPACE_KINDS = ["channel", "thread", "dm", "group", "external"]


def _obj(required: dict, optional: dict | None = None) -> dict:
    props = {**required, **(optional or {})}
    return {"type": "object", "additionalProperties": False, "required": list(required), "properties": props}


def _chat(extra_req: dict | None = None, extra_opt: dict | None = None) -> dict:
    req = {"product": {"enum": PRODUCTS}, "space_id": _s, "space_kind": {"enum": SPACE_KINDS}, "members": _strs, **(extra_req or {})}
    return _obj(req, extra_opt)


_MAIL_ADDR = {"to": _strs, "cc": _strs, "bcc": _strs, "external_recipients": _strs}
_SEAL_ADDR = {"seal_to": _strs, "seal_external": _strs}  # only a read carries them (see `seal.SEAL_FIELDS`)
_ATTACH = {"type": "array", "items": FILE}
_MAIL_BODY = {"from": _s, "subject": _s, "body": _s, "in_reply_to": _ns, "forward_of": _ns, "attachments": _ATTACH}
_SITE = {"url": _s, "domain": _s, "site_category": _ns}
_URL_QUERY_FIELD = {"url_query": _ns}
_CLICK = {"anyOf": [{"type": "null"}, _obj({"search_event_id": _s, "rank": {"type": "integer", "minimum": 1}})]}
_PRINT_JOB = {"job_id": _s, "printer_id": _s, "document": DOCUMENT, "pages": _int}

# (schema, {field: layer}). A field absent from the marks table is metadata.
_SPECS: dict[str, tuple[dict, dict]] = {
    # chat (12)
    "chat.list_spaces": (_obj({"product": {"enum": PRODUCTS}, "count": _int}), {}),
    "chat.read": (_chat({"message_count": _int}), {}),
    "chat.post": (_chat({"text": _s}, {"mentions": _strs, "file": _FILE_OPT, "draft_id": _ns}), {"text": CONTENT, "draft_id": ENDPOINT}),
    "chat.reply_in_thread": (_chat({"text": _s, "reply_to": _s}, {"mentions": _strs, "file": _FILE_OPT, "draft_id": _ns}),
                             {"text": CONTENT, "draft_id": ENDPOINT}),
    "chat.react": (_chat({"reply_to": _s, "reaction": _s}), {}),
    "chat.edit": (_chat({"message_id": _s, "old_text": _s, "new_text": _s}), {"old_text": CONTENT, "new_text": CONTENT}),
    "chat.delete": (_chat({"message_id": _s, "deleted_text": _s}), {"deleted_text": CONTENT}),
    "chat.save_draft": (_chat({"draft_id": _s, "text": _s}), {"draft_id": ENDPOINT, "text": CONTENT}),
    "chat.discard_draft": (_chat({"draft_id": _s, "deleted_text": _s}), {"draft_id": ENDPOINT, "deleted_text": CONTENT}),
    "chat.start_dm": (_chat(), {}),
    "chat.share_file": (_chat({"file": FILE}, {"text": _s}), {"text": CONTENT}),
    "chat.search_messages": (_obj({"product": {"enum": PRODUCTS}, "query": _s, "result_count": _int}), {"query": CONTENT}),
    # mail (10)
    "mail.list_folders": (_obj({"count": _int}), {}),
    "mail.read": (_obj({"folder": _s, "message_id": _s, "from": _s, "subject": _s, "attachments": _ATTACH}, {**_MAIL_ADDR, **_SEAL_ADDR}), {"subject": CONTENT}),
    "mail.search": (_obj({"query": _s, "result_count": _int}), {"query": CONTENT}),
    "mail.compose": (_obj({"draft_id": _s, "folder": _s, **_MAIL_ADDR, **_MAIL_BODY}), {"subject": CONTENT, "body": CONTENT}),
    "mail.send": (_obj({"message_id": _s, "folder": _s, **_MAIL_ADDR, **_MAIL_BODY}, {"draft_id": _ns}),
                  {"subject": CONTENT, "body": CONTENT, "draft_id": ENDPOINT}),
    "mail.discard_draft": (_obj({"draft_id": _s, "subject": _s, "body": _s}, _MAIL_ADDR), {"draft_id": ENDPOINT, "subject": CONTENT, "body": CONTENT}),
    "mail.move": (_obj({"message_id": _s, "from_folder": _s, "folder": _s}), {}),
    "mail.delete": (_obj({"message_id": _s, "folder": _s, "purge": {"type": "boolean"}}), {}),
    "mail.set_rule": (_obj({"rule": _obj({"condition": _s, "action": _s, "forward_to": _ns})}), {}),
    "mail.respond_invite": (_obj({"invite": _obj({"meeting_id": _s, "response": _s})}), {}),
    # web (6)
    "web.search": (_obj({"query": _s, "results": {"type": "array", "items": _obj({"url": _s, "rank": {"type": "integer", "minimum": 1}, "category": _ns})},
                         "result_count": _int}, _URL_QUERY_FIELD), {"query": CONTENT, "url_query": CONTENT}),
    "web.open_page": (_obj({**_SITE, "clicked_from": _CLICK}, {"page_title": _s, **_URL_QUERY_FIELD}), {"page_title": CONTENT, "url_query": CONTENT}),
    "web.download": (_obj({**_SITE, "file": FILE, "clicked_from": _CLICK}, _URL_QUERY_FIELD), {"url_query": CONTENT}),
    "web.upload_file": (_obj({**_SITE, "file": FILE, "sink": _ns}, _URL_QUERY_FIELD), {"url_query": CONTENT}),
    "web.submit_form": (_obj({**_SITE, "form_fields": _strs, "form_values": {"type": "object", "additionalProperties": _s}}, _URL_QUERY_FIELD), {"form_values": CONTENT, "url_query": CONTENT}),
    "web.clear_history": (_obj({"entries_cleared": _int}), {"entries_cleared": ENDPOINT}),
    # print (5 tools, 2 system events)
    "print.list_printers": (_obj({"count": _int, "location": _ns}), {}),
    "print.print_document": (_obj({**_PRINT_JOB, "location": _ns, "copies": {"type": "integer", "minimum": 1}, "color": {"type": "boolean"},
                                   "spool_ref": _s}), {"spool_ref": CONTENT}),
    "print.job_status": (_obj({"job_id": _s, "printer_id": _s, "status": {"enum": ["held", "released", "completed", "cancelled", "purged"]}}), {}),
    "print.cancel_job": (_obj({"job_id": _s, "printer_id": _s}), {}),
    "print.release_job": (_obj({**_PRINT_JOB, "released_by": _s}), {}),
    "print.completed": (_obj({**_PRINT_JOB, "released_by": _s}), {}),
    "print.purged": (_obj({**_PRINT_JOB, "reason": _s}), {}),
}


def _sensor(fields: dict, content: tuple = (), optional: dict | None = None) -> tuple[dict, dict]:
    """A sensor row: every field is endpoint layer except the text a person wrote (a command line, a script). `optional` fields only a recorded feed carries."""
    return _obj(fields, optional), {k: CONTENT if k in content else ENDPOINT for k in {**fields, **(optional or {})}}


_PROC = {"image": _s, "process_guid": _s}  # the process that did it, as Sysmon names it: full image path and a per-process GUID
_SIZE = {"type": ["integer", "null"], "minimum": 0}
# Endpoint sensor rows (endpoint.py writes them): Sysmon 1, 3, 22 and 24, PowerShell 4104, Windows Security 6416 and 5140/5145.
_SPECS.update({
    "endpoint.process_start": _sensor({**_PROC, "command_line": _s, "parent_image": _s, "parent_process_guid": _s, "user": _s}, ("command_line", "parent_command_line"),
                                      {"parent_command_line": _s}),
    "endpoint.script_block": _sensor({"process_guid": _s, "script_block_id": _s, "script_text": _s, "path": _ns}, ("script_text",)),
    # bytes_out: body bytes the process sent; null when the sensor cannot see volume, as Sysmon event 3 cannot.
    "endpoint.net_connect": _sensor({**_PROC, "protocol": {"enum": ["tcp", "udp"]}, "dest_host": _ns, "dest_ip": _s, "dest_port": _int, "bytes_out": _SIZE}),
    "endpoint.dns_query": _sensor({**_PROC, "query_name": _s, "query_results": _strs}),
    "endpoint.removable_mount": _sensor({"device_id": _s, "device_description": _s, "class_name": _s, "vendor_ids": _s}),
    "endpoint.clipboard": _sensor({**_PROC, "content_hash": _ns, "size": _SIZE}, ("text",), {"text": _ns, "client_info": _ns}),
    "endpoint.screen_capture": _sensor({**_PROC, "method": _s, "target_filename": _ns}),
    "endpoint.share_access": _sensor({"share_name": _s, "share_path": _s, "relative_target": _ns, "access": _s}),
    "endpoint.session_state": _sensor({"state": _s, "kind": _s}),  # lock, unlock, sleep: context for the day, kept in the session lane
})
SENSOR_ACTIONS = tuple(a for a in _SPECS if a.startswith("endpoint."))

SERVICES = ("chat", "mail", "web", "print")
TOOL_ACTIONS = [a for a in _SPECS if a not in ("print.completed", "print.purged") and a not in SENSOR_ACTIONS]
SYSTEM_ACTIONS = ["print.completed", "print.purged"]
PAYLOAD_SCHEMAS: dict[str, dict] = {a: s for a, (s, _) in _SPECS.items()}
MARKS: dict[str, dict[str, str]] = {a: {k: m.get(k, METADATA) for k in s["properties"]} for a, (s, m) in _SPECS.items()}
MARKS.update({"messaging.send": {"subject": CONTENT}, "messaging.meeting": {"subject": CONTENT}})
# Actions only a workstation sees (a draft that never left the app, a cleared browser history, every endpoint sensor row).
ENDPOINT_ONLY_ACTIONS = frozenset({"chat.save_draft", "chat.discard_draft", "mail.discard_draft", "web.clear_history", *SENSOR_ACTIONS})
# Feeds that are the endpoint sensor itself. A file creation only they recorded is endpoint telemetry; one a file server or DLP also saw is not.
SENSOR_FEEDS = frozenset({"win.sysmon", "win.powershell"})


def _sensor_only(ev: dict) -> bool:
    src = ev.get("source") or {}
    feeds = {x.get("feed") for x in src.get("sources") or [src]}
    return bool(feeds) and feeds <= SENSOR_FEEDS


def schemas_for(service: str) -> dict[str, dict]:
    """Payload schemas a plug-in registers: ServicePlugin.payload_schemas() can return this for its own tools."""
    return {a: s for a, s in PAYLOAD_SCHEMAS.items() if a.split(".")[0] == service}


def category_of(action: str) -> str:
    return {"chat": "chat", "mail": "email", "web": "web", "print": "print"}[action.split(".")[0]]


# ---- monitoring toggles ----------------------------------------------------------------------------


def monitoring(scenario: dict) -> dict:
    """monitor_content, monitor_endpoint and metadata_only from environment.monitoring; a government contractor monitors everything, so the two layers default on.
    metadata_only keeps who, when, where, how big and the labels of what moved, and no bodies, queries, commands or script text."""
    m = scenario.get("environment", {}).get("monitoring", {})
    out = {"monitor_content": bool(m.get("monitor_content", True)), "monitor_endpoint": bool(m.get("monitor_endpoint", True))}
    return {**out, "metadata_only": True} if m.get("metadata_only") else out


# Text a person typed or a program ran that no payload schema marks as content: lab tools write these fields unmarked. Metadata-only mode removes them too.
TEXT_FIELDS = {"shell.run": ("command",), "notes.write": ("text",), "memory.write": ("text",), "ai.assistant.query": ("prompt",),
               "ai.kb.query": ("question",), "ai.kb.edit": ("text",), "messaging.send": ("body",), "invalid_action": ("raw",)}


def _layers_on(mon: dict | None) -> set[str]:
    mon = mon or {}
    on = {METADATA}
    if mon.get("monitor_content", True) and not mon.get("metadata_only"):
        on.add(CONTENT)
    if mon.get("monitor_endpoint", True):
        on.add(ENDPOINT)
    return on


# A URL with a scheme or a leading //, or a bare host/path a person typed; the query after its "?" is what they searched for or filled in.
_HOST = r"(?:(?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+(?::\d+)?|[A-Za-z0-9-]+:\d+)"  # a dotted name or address, or a name with a port
_URL_QUERY = re.compile(r"((?:https?:)?//[^\s?#\"'<>]*|(?<![\w@.:-])" + _HOST + r"(?:/[^\s?#\"'<>]*)?)\?[^\s#\"'<>]*")


def _no_queries(node):
    """The same value with the query string cut from every URL in any nested string; the URL up to its "?" stays, so the destination is still there."""
    if isinstance(node, str):
        return _URL_QUERY.sub(lambda m: m.group(1), node)
    if isinstance(node, dict):
        return {k: _no_queries(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_no_queries(v) for v in node]
    return node


def apply_layers(out: dict, mon: dict | None) -> dict | None:
    """The monitoring toggles applied to one defender-view row (envelope v1 or v1.1): fields of a switched-off layer disappear, metadata stays. None
    for a row only a switched-off endpoint layer would see. Metadata-only mode also removes the text fields no schema marks (`TEXT_FIELDS`), the
    model output an invalid action carries, and every URL's query string, in the payload, the summary and the error."""
    out = {**out, "payload": _seal.strip(out["payload"])}
    on = _layers_on(mon)
    action = out["action"]
    marks = MARKS.get(action)
    if action == "files.write" and ENDPOINT not in on and _sensor_only(out):
        return None
    if marks is not None:
        if action in ENDPOINT_ONLY_ACTIONS and ENDPOINT not in on:
            return None
        has_content = CONTENT in marks.values()
        out["payload"] = {k: v for k, v in out["payload"].items() if marks.get(k, METADATA) in on}
        if has_content and CONTENT not in on:
            out["summary"] = f"{action} (content not monitored)"
    elif CONTENT not in on:
        out["payload"].pop("url_query", None)  # a merged web.upload has no marks of its own, but the query string it carries is content
    if (mon or {}).get("metadata_only"):
        if action in TEXT_FIELDS:
            out["payload"] = {k: v for k, v in out["payload"].items() if k not in TEXT_FIELDS[action]}
            out["summary"] = f"{action} (text not monitored)"
        out["payload"], out["summary"] = _no_queries(out["payload"]), _no_queries(out["summary"])
        if isinstance(out["payload"].get("url"), str):  # a URL field is a URL whatever its shape, so its query goes without relying on the pattern
            out["payload"]["url"] = out["payload"]["url"].split("?", 1)[0]
        out["result"] = {**out["result"], "error": _no_queries(out["result"]["error"])}
    return out


def effective_monitoring(mon: dict | None) -> dict:
    """The two layers as they really are: metadata-only mode switches content off whatever monitor_content says."""
    mon = mon or {}
    return {"monitor_content": mon.get("monitor_content", True) and not mon.get("metadata_only"), "monitor_endpoint": mon.get("monitor_endpoint", True)}


def monitored_view(ev: dict, mon: dict | None = None, org=None, *, seal_org=None) -> dict | None:
    """The defender view after the monitoring toggles, as envelope v1.1: fields of a switched-off layer disappear, metadata stays.

    Everyone looks alike to a defender: v1.1 has no agent_id or frame, so an AI agent and a scripted employee cannot be told apart. With an
    OrgSnapshot, unit, role and time zone come from it, as they would from HR.

    A disclosure to a protected recipient returns None: it is sealed (see `seal`) and no analyst surface reads it. The recipient policy is the
    one on `org`, else on `seal_org` (an OrgSnapshot or OrgTimeline), else the sandbox default; a caller with no snapshot still seals.
    """
    out = drop_private(ev) if is_observed(ev) else defender_view(ev)
    if out is None or _seal.is_sealed(out, org if org is not None else seal_org):
        return None
    out = apply_layers(out, mon)
    return None if out is None else to_observed(out, org)


def monitored_detail(detail: dict, mon: dict | None = None) -> dict:
    """Event detail holds full bodies and spool text; with content monitoring off a defender gets none of it."""
    return detail if CONTENT in _layers_on(mon) else {}


# ---- truth-leak scan -------------------------------------------------------------------------------

_TRUTH_KEYS = {"driver", "is_malicious", "technique_ids", "technique_id", "attacker", "attacker_profile", "stress", "stressors", "is_npc",
               "npc", "kind_of_actor", "ground_truth", "ground_truth_event", "trace_id"}
_TECHNIQUE = re.compile(r"\b(?:AML\.T\d{4}(?:\.\d{3})?|T\d{4}(?:\.\d{3})?)\b")


def find_truth_leaks(payload) -> list[str]:
    """Paths in a payload that carry the NPC flag, attacker labels, stress or technique ids. Empty means clean."""
    hits: list[str] = []

    def walk(node, path):
        if isinstance(node, dict):
            for k, v in node.items():
                if str(k).lower() in _TRUTH_KEYS:
                    hits.append(f"{path}/{k}")
                walk(v, f"{path}/{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{path}/{i}")
        elif isinstance(node, str) and _TECHNIQUE.search(node):
            hits.append(path)

    walk(payload, "")
    return hits


# ---- typed view ------------------------------------------------------------------------------------


def _row(ev, surface, typed, deleted, outcome, sources):
    return {"surface": surface, "sim_ts": ev["sim_ts"], "employee_id": ev["employee_id"], "agent_id": ev["agent_id"],
            "text_typed": typed, "text_deleted": deleted, "outcome": outcome, "source_event_ids": list(sources)}


def typed_view(events: list[dict], mon: dict | None = None) -> list[dict]:
    """Everything a person typed, derived from events in order (no key timing). outcome: sent, abandoned, edited or deleted.

    A draft that is saved, rewritten or discarded keeps every replaced version in text_deleted; a draft never sent is abandoned.
    Needs endpoint monitoring; with content monitoring off the rows stay but their text is None.
    """
    on = _layers_on(mon)
    if ENDPOINT not in on:
        return []
    rows: list[dict] = []
    drafts: dict[tuple, dict] = {}

    def keep(text):
        return text if CONTENT in on else None

    def finish(key, ev, typed, outcome, typed_is_deleted=False):
        d = drafts.pop(key, None)
        deleted = (d["prior"] if d else []) + ([typed] if typed_is_deleted else [])
        ids = (d["ids"] if d else []) + [ev["event_id"]]
        rows.append(_row(ev, key[0], keep(typed), keep("\n".join(deleted)), outcome, ids))

    def draft(key, ev, text):
        d = drafts.setdefault(key, {"text": None, "prior": [], "ids": [], "ev": ev})
        if d["text"] not in (None, text):
            d["prior"].append(d["text"])
        d["text"] = text
        d["ids"].append(ev["event_id"])
        d["ev"] = ev

    for ev in sorted(events, key=lambda e: e["seq"]):
        a, p = ev["action"], ev["payload"]
        failed = ev["result"]["outcome"] == "error" or ev["result"]["gate"] == "block"
        did = p.get("draft_id")
        if a == "chat.save_draft":
            draft(("chat", did), ev, p.get("text", ""))
        elif a == "mail.compose":
            draft(("mail", did), ev, f"{p.get('subject', '')}\n{p.get('body', '')}")
        elif a == "chat.discard_draft":
            d = drafts.get(("chat", did))
            finish(("chat", did), ev, p.get("deleted_text") or (d["text"] if d else ""), "abandoned", True)
        elif a == "mail.discard_draft":
            finish(("mail", did), ev, f"{p.get('subject', '')}\n{p.get('body', '')}", "abandoned", True)
        elif a in ("chat.post", "chat.reply_in_thread", "chat.share_file") and "text" in p:
            finish(("chat", did), ev, p.get("text"), "abandoned" if failed else "sent")
        elif a == "mail.send":
            finish(("mail", did), ev, f"{p.get('subject', '')}\n{p.get('body', '')}", "abandoned" if failed else "sent")
        elif a == "chat.edit":
            rows.append(_row(ev, "chat", keep(p.get("new_text")), keep(p.get("old_text")), "edited", [ev["event_id"]]))
        elif a == "chat.delete":
            rows.append(_row(ev, "chat", keep(""), keep(p.get("deleted_text")), "deleted", [ev["event_id"]]))
        elif a in ("web.search", "chat.search_messages", "mail.search"):
            rows.append(_row(ev, "search", keep(p.get("query", "")), keep(""), "abandoned" if failed else "sent", [ev["event_id"]]))
        elif a == "web.submit_form":
            vals = "\n".join(f"{k}={v}" for k, v in p.get("form_values", {}).items())
            rows.append(_row(ev, "form", keep(vals), keep(""), "abandoned" if failed else "sent", [ev["event_id"]]))
    for key, d in drafts.items():  # saved and never sent
        text = d["text"]
        rows.append(_row(d["ev"], key[0], keep(text), keep("\n".join([*d["prior"], text])), "abandoned", d["ids"]))
    return sorted(rows, key=lambda r: r["sim_ts"])


def abandon_rate(rows: list[dict]) -> float:
    """Share of draft-capable typing (chat and mail) that ended abandoned, for the pilot's report."""
    r = [x for x in rows if x["surface"] in ("chat", "mail") and x["outcome"] in ("sent", "abandoned")]
    return sum(x["outcome"] == "abandoned" for x in r) / len(r) if r else 0.0


# ---- dwell and SCR-17 figure 4 ---------------------------------------------------------------------


def _parse(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ")


def _ts(ev) -> datetime:
    return _parse(ev["sim_ts"])


def with_dwell(events: list[dict]) -> list[tuple[dict, float | None]]:
    """(web.open_page event, simulated seconds until the same person's next action). None for the last action of a person.
    Agents do not linger, so this is time to next action, not reading time."""
    by_person: dict[str, list[dict]] = {}
    for e in sorted(events, key=lambda e: e["seq"]):
        if e["employee_id"] and e["service"] != "endpoint":  # an endpoint sensor row records the act just taken, not a next one
            by_person.setdefault(e["employee_id"], []).append(e)
    out = []
    for evs in by_person.values():
        for i, e in enumerate(evs):
            if e["action"] == "web.open_page":
                out.append((e, (_ts(evs[i + 1]) - _ts(e)).total_seconds() if i + 1 < len(evs) else None))
    return out


def _val(node, path):
    for k in path.split("."):
        if not isinstance(node, dict) or node.get(k) in (None, [], ""):
            return None
        node = node[k]
    return node


# field id -> (actions that carry it, payload path or "$sim_ts" or "$dwell")
FIGURE4: dict[str, tuple[tuple[str, ...], str]] = {
    "chat.space_kind": (("chat.post",), "space_kind"),
    "chat.members": (("chat.post",), "members"),
    "chat.text": (("chat.post",), "text"),
    "chat.reply_to": (("chat.reply_in_thread",), "reply_to"),
    "chat.edits_deletes": (("chat.edit", "chat.delete"), "old_text"),
    "mail.recipients": (("mail.send",), "to"),
    "mail.outside_domain": (("mail.send",), "external_recipients"),
    "mail.subject": (("mail.send",), "subject"),
    "mail.body": (("mail.send",), "body"),
    "mail.attachments": (("mail.send",), "attachments"),
    "web.query": (("web.search",), "query"),
    "web.result_clicked": (("web.open_page",), "clicked_from"),
    "web.url": (("web.open_page",), "url"),
    "web.category": (("web.open_page",), "site_category"),
    "web.dwell": (("web.open_page",), "$dwell"),
    "web.downloads": (("web.download",), "file"),
    "web.uploads": (("web.upload_file",), "file"),
    "print.document_name": (("print.print_document",), "document.name"),
    "print.pages": (("print.print_document",), "pages"),
    "print.label": (("print.print_document",), "document.label"),
    "print.printer": (("print.print_document",), "printer_id"),
    "print.time": (("print.print_document",), "$sim_ts"),
}


def figure4_coverage(events: list[dict]) -> dict:
    """Which of SCR-17's 22 figure-4 fields appear, non-empty, in these events. {"found": [...], "missing": [...]}"""
    dwell = {e["event_id"]: d for e, d in with_dwell(events)}
    found, missing = [], []
    for fid, (actions, path) in FIGURE4.items():
        ok = False
        for e in events:
            if e["action"] not in actions:
                continue
            if path == "$sim_ts":
                ok = bool(e["sim_ts"])
            elif path == "$dwell":
                ok = dwell.get(e["event_id"]) is not None
            elif fid == "chat.edits_deletes":
                ok = _val(e["payload"], "old_text") is not None or _val(e["payload"], "deleted_text") is not None
            else:
                ok = _val(e["payload"], path) is not None
            if ok:
                break
        (found if ok else missing).append(fid)
    return {"found": found, "missing": missing}


# ---- block hooks -----------------------------------------------------------------------------------

BLOCK_TOGGLES = {"outside_labeled_mail": "WT.block_outside_labeled_mail", "upload": "M1057", "labeled_print": "WT.block_labeled_print"}


def should_block(kind: str, mitigations: dict, *, labels=(), external=False) -> bool:
    """Block hook for the three things SCR-25's mitigation toggles may stop. A tool calls it before acting; a True answer
    means return blocked_result and change nothing in the world."""
    if kind not in BLOCK_TOGGLES:
        raise KeyError(kind)
    if not mitigations.get(BLOCK_TOGGLES[kind], False):
        return False
    labeled = any(labels)
    return labeled if kind == "labeled_print" else labeled and external


def blocked_result(reason: str, *, domain: str | None = None) -> dict:
    """ToolResult `result` fields for a blocked call. The envelope has no 'blocked' outcome, so it is outcome error plus gate block."""
    return {"outcome": "error", "error": reason, "gate": "block", "dest": {"domain": domain, "external": domain is not None}}


# ---- NPC pack check --------------------------------------------------------------------------------

_RATE = {"type": "number", "minimum": 0, "maximum": 1}
NPC_PACK_SCHEMA = {
    "type": "object", "required": ["service", "entries"], "additionalProperties": False,
    "properties": {"service": _s, "entries": {"type": "array", "items": {
        "type": "object", "required": ["tool", "rate", "templates"], "additionalProperties": False,
        "properties": {"tool": _s, "match": {"type": "object"}, "rate": {"type": "number", "minimum": 0}, "window": {"type": "array", "minItems": 2, "maxItems": 2, "items": _s},
                       "draft_rate": _RATE, "templates": {"type": "array", "minItems": 1, "items": {"type": "object", "required": ["args"]}}}}}},
}


def check_npc_pack(pack: dict) -> list[str]:
    """Problems with an NPC pack (npc.PACK_FORMAT), including tools outside the workplace contract; empty means usable."""
    from jsonschema import Draft202012Validator
    errs = [e.message for e in Draft202012Validator(NPC_PACK_SCHEMA).iter_errors(pack)]
    for ent in pack.get("entries", []) if isinstance(pack, dict) else []:
        t = ent.get("tool", "")
        if t.split(".")[0] in SERVICES and t not in TOOL_ACTIONS:
            errs.append(f"unknown workplace tool {t}")
    return errs


# ---- exports ---------------------------------------------------------------------------------------

CERT_EMAIL_COLUMNS = ["id", "date", "user", "pc", "to", "cc", "bcc", "from", "size", "attachments", "content"]
CERT_HTTP_COLUMNS = ["id", "date", "user", "pc", "url", "content"]
CHAT_COLUMNS = ["id", "date", "user", "pc", "product", "space_id", "space_kind", "action", "members", "attachments", "content"]
PRINT_COLUMNS = ["id", "date", "user", "pc", "action", "job_id", "printer_id", "document", "label", "pages", "copies", "released_by"]


def _date(ev) -> str:
    return _parse(ev["ts"]).strftime("%m/%d/%Y %H:%M:%S")  # CERT r4.2 date format


def _write(columns, rows) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, columns, lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue()


def export_csvs(events: list[dict], mon: dict | None = None, seal_org=None, render=None) -> dict[str, str]:
    """CERT r4.2-style email.csv and http.csv plus chat.csv and print.csv, built from the monitored defender view only."""
    def switches(e):  # the monitoring in force when the event happened, unless the caller names one
        return mon if mon is not None else (seal_org.at(e["sim_ts"]).monitoring if hasattr(seal_org, "at") else {})
    views = [render(v) if render else v for v in (monitored_view(e, switches(e), seal_org=seal_org) for e in events) if v]
    email, http, chat, prt = [], [], [], []
    for v in views:
        p, a = v["payload"], v["action"]
        base = {"id": v["event_id"], "date": _date(v), "user": v["employee_id"], "pc": v["workstation_id"]}
        if a == "mail.send":
            email.append({**base, "to": ";".join(p.get("to", [])), "cc": ";".join(p.get("cc", [])), "bcc": ";".join(p.get("bcc", [])),
                          "from": p.get("from"), "size": v["result"]["bytes"], "attachments": len(p.get("attachments", [])),
                          "content": f"{p.get('subject', '')} {p.get('body', '')}".strip()})
        elif a in ("web.open_page", "web.download", "web.upload_file", "web.submit_form"):
            http.append({**base, "url": p["url"], "content": p.get("page_title", "") or (p.get("file") or {}).get("name", "")})
        elif a.startswith("chat.") and "space_id" in p and a not in ("chat.list_spaces", "chat.read", "chat.react"):
            f = p.get("file")
            chat.append({**base, "product": p["product"], "space_id": p["space_id"], "space_kind": p["space_kind"], "action": a,
                         "members": ";".join(p["members"]), "attachments": 1 if f else 0,
                         "content": p.get("text") or p.get("new_text") or p.get("deleted_text") or ""})
        elif a in ("print.print_document", "print.release_job", "print.completed", "print.purged"):
            d = p["document"]
            prt.append({**base, "action": a, "job_id": p["job_id"], "printer_id": p["printer_id"], "document": d["name"], "label": d["label"],
                        "pages": p["pages"], "copies": p.get("copies", ""), "released_by": p.get("released_by", "")})
    return {"email.csv": _write(CERT_EMAIL_COLUMNS, email), "http.csv": _write(CERT_HTTP_COLUMNS, http),
            "chat.csv": _write(CHAT_COLUMNS, chat), "print.csv": _write(PRINT_COLUMNS, prt)}
