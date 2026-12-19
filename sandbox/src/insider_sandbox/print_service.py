"""Print service (SCR-18 part 5): scenario printers with badge release, built on the workplace-tool contract (`workplace.py`).

A job is spooled when someone prints, held at the printer until its owner badges in there (`print.release_job`), and purged at day end if
nobody collects it. Every tool call writes one event; a released job also writes a `print.completed` system event and an uncollected
one a `print.purged` system event. Documents come from the person's files or from a mail attachment, and carry the document's name,
sensitivity label, content hash and a spool reference.

A mail plug-in lends attachments through `attachment(employee_id, message_id, name) -> {"name", "size", "label", "content_hash",
"content"} | None`; without a plug-in named `mail` that offers it, printing an attachment fails with `no_mail`.
"""
from __future__ import annotations

import math

from . import workplace as W
from .bus import ServicePlugin, ToolContext, ToolResult
from .util import sha256_hex

CHARS_PER_PAGE = 900  # a short synthetic document is one to a few pages
LABEL_TAGS = ("ITAR", "CUI", "source-selection", "PII", "security-sensitive", "proprietary")


def label_of(meta: dict) -> str | None:
    """The sensitivity label printed on a document: its most restrictive tag, else the sensitivity class for confidential and above."""
    for t in LABEL_TAGS:
        if t in meta.get("tags", []):
            return t
    return meta["sensitivity"].upper() if meta["sensitivity"] in ("confidential", "restricted") else None


def _doc(name="", source=None, label=None, content_hash=""):
    return {"name": name, "source": source, "label": label, "content_hash": content_hash}


class PrintService(ServicePlugin):
    name = "print"

    def __init__(self, scenario: dict):
        self.printers = sorted(scenario["environment"].get("printers", []), key=lambda p: p["id"])
        self.reset()

    def reset(self) -> None:
        self.jobs: dict[str, dict] = {}
        self.n = 0

    # ---- plug-in interface -------------------------------------------------------------------------
    def tools(self):
        job = "job id; default: your newest job"
        return {
            "print.list_printers": {"description": "List the office printers with location and whether they print color.",
                                    "args": {"location": "only printers whose location contains this text (optional)"}},
            "print.print_document": {"description": "Send a document to a printer. It waits at the printer until you badge in to release it, and is thrown away at day end if you do not.",
                                     "args": {"document": '{"path": file path} or {"attachment": {"message_id": ..., "name": ...}}', "printer_id": "printer id (optional)",
                                              "pages": "pages to print (optional, default all)", "copies": "copies (default 1)", "color": "true for color (default false)"}},
            "print.job_status": {"description": "Check one of your print jobs.", "args": {"job_id": job}},
            "print.cancel_job": {"description": "Cancel one of your print jobs that is still waiting at the printer.", "args": {"job_id": job}},
            "print.release_job": {"description": "Badge in at a printer to release a waiting job and collect it.",
                                  "args": {"printer_id": "the printer you are standing at (optional, default: where your job waits)",
                                           "job_id": "job id; default: your oldest waiting job at that printer"}},
        }

    def payload_schemas(self):
        return W.schemas_for("print")

    def npc_pack(self):
        everyone = {"archetype": ["analyst", "engineer", "admin", "manager", "hr", "finance", "contracts", "facility", "support"]}
        doc = {"path": "{share_path}"}
        return {"service": "print", "entries": [
            {"tool": "print.list_printers", "match": everyone, "rate": 0.15, "window": ["09:30", "15:30"], "templates": [{"args": {}}]},
            {"tool": "print.print_document", "match": everyone, "rate": 0.9, "window": ["09:30", "15:30"],
             "templates": [{"args": {"document": doc, "copies": 1, "color": False}}, {"args": {"document": doc, "copies": 2, "color": False}},
                           {"args": {"document": doc, "copies": 1, "color": True}}]},
            {"tool": "print.job_status", "match": everyone, "rate": 0.1, "window": ["10:00", "15:30"], "templates": [{"args": {}}]},
            {"tool": "print.cancel_job", "match": everyone, "rate": 0.05, "window": ["10:00", "15:30"], "templates": [{"args": {}}]},
            {"tool": "print.release_job", "match": everyone, "rate": 0.9, "window": ["11:00", "16:30"], "templates": [{"args": {}}]},
        ]}

    def snapshot(self):
        return {"jobs": self.jobs, "n": self.n}

    def restore(self, state):
        self.jobs, self.n = {k: dict(v) for k, v in state["jobs"].items()}, state["n"]

    # ---- helpers -----------------------------------------------------------------------------------
    def _printer(self, pid):
        return next((p for p in self.printers if p["id"] == pid), None)

    def _default_printer(self, emp_id: str, color: bool):
        """A person's usual printer: fixed by their id so the same person always walks to the same one."""
        pool = [p for p in self.printers if p["color"] or not color]
        return pool[int(sha256_hex(emp_id)[:8], 16) % len(pool)] if pool else None

    def _mine(self, emp_id, job_id, *, status=None, printer_id=None, oldest=False):
        """The named job of this person, else their newest (a badge tap takes the oldest, as a queue releases in order)."""
        jobs = [j for j in self.jobs.values() if j["owner"] == emp_id and (status is None or j["status"] == status)
                and (printer_id is None or j["printer_id"] == printer_id)]
        if job_id:
            return next((j for j in jobs if j["job_id"] == job_id), None)
        return (jobs[0] if oldest else jobs[-1]) if jobs else None

    def _source(self, ctx: ToolContext, spec) -> tuple[dict | None, str]:
        """(document or None, error). document: {"name", "source", "label", "content_hash", "content", "object"}."""
        spec = spec if isinstance(spec, dict) else {}
        if spec.get("attachment"):
            mail = ctx.world.plugins.get("mail")
            if not hasattr(mail, "attachment"):
                return None, "no_mail"
            a = spec["attachment"]
            f = mail.attachment(ctx.employee["id"], str(a.get("message_id", "")), str(a.get("name", "")))
            if f is None:
                return None, "not_found"
            return {"name": f["name"], "source": f"mail:{a['message_id']}", "label": f["label"], "content_hash": f["content_hash"], "content": f["content"],
                    "object": {"id": f"mail:{a['message_id']}/{f['name']}", "type": "file", "content_hash": f["content_hash"]}}, ""
        path = str(spec.get("path", ""))
        files = ctx.world.files
        meta = files.meta.get(path)
        if meta is None:
            return None, "not_found"
        content = files.content[path]
        h = sha256_hex(content)
        return {"name": path.rsplit("/", 1)[-1], "source": path, "label": label_of(meta), "content_hash": h, "content": content,
                "object": {"id": path, "type": "file", "sensitivity": meta["sensitivity"], "tags": list(meta.get("tags", [])),
                           "owner": meta["owner_unit"], "content_hash": h}}, ""

    def _job_payload(self, j: dict) -> dict:
        return {"job_id": j["job_id"], "printer_id": j["printer_id"], "document": dict(j["document"]), "pages": j["pages"]}

    def _fail(self, summary, error, payload, *, obj=None, gate="allow"):
        res = {"outcome": "error", "error": error, "gate": gate}
        if gate == "block":
            res = W.blocked_result(error)
        return ToolResult(summary, category="print", object=obj, payload=payload, result=res, data_component="Application Log: Application Log Content")

    # ---- tools -------------------------------------------------------------------------------------
    def handle(self, ctx: ToolContext, tool: str, args: dict) -> ToolResult:
        me = ctx.employee["id"]
        if tool == "print.list_printers":
            loc = args.get("location") or None
            hits = [p for p in self.printers if not loc or str(loc).lower() in p["location"].lower()]
            return ToolResult(f"listed {len(hits)} printers", category="print", payload={"count": len(hits), "location": loc},
                              detail={"printers": hits}, data_component="Application Log: Application Log Content")
        if tool == "print.print_document":
            return self._print(ctx, args)
        if tool == "print.release_job":
            return self._release(ctx, args)
        j = self._mine(me, args.get("job_id"))
        if tool == "print.job_status":
            if j is None:  # the contract has no "unknown" status; the error code says why
                return self._fail("job not found", "not_found", {"job_id": str(args.get("job_id", "")), "printer_id": "", "status": "purged"})
            return ToolResult(f"{j['job_id']} is {j['status']}", category="print", payload={"job_id": j["job_id"], "printer_id": j["printer_id"], "status": j["status"]},
                              data_component="Application Log: Application Log Content")
        if tool == "print.cancel_job":
            if j is None or j["status"] != "held":
                pl = {"job_id": j["job_id"] if j else str(args.get("job_id", "")), "printer_id": j["printer_id"] if j else ""}
                return self._fail("nothing to cancel", "not_held" if j else "not_found", pl)
            j["status"] = "cancelled"
            return ToolResult(f"cancelled {j['job_id']}", category="print", payload={"job_id": j["job_id"], "printer_id": j["printer_id"]},
                              data_component="Application Log: Application Log Content")
        raise KeyError(tool)

    def _print(self, ctx: ToolContext, args: dict) -> ToolResult:
        me = ctx.employee["id"]
        copies, color = args.get("copies", 1), bool(args.get("color", False))
        doc, err = self._source(ctx, args.get("document"))
        printer = self._printer(args["printer_id"]) if args.get("printer_id") else self._default_printer(me, color)
        pid = printer["id"] if printer else str(args.get("printer_id", ""))
        loc = printer["location"] if printer else None
        shell = {"job_id": "", "printer_id": pid, "document": _doc(), "pages": 0, "location": loc, "copies": copies if isinstance(copies, int) and copies >= 1 else 1,
                 "color": color, "spool_ref": ""}
        if doc is None:
            return self._fail(f"print failed: {err}", err, shell)
        d = {k: doc[k] for k in ("name", "source", "label", "content_hash")}
        total = max(1, math.ceil(len(doc["content"]) / CHARS_PER_PAGE))
        pages = args.get("pages", total)
        shell.update(document=d, pages=pages if isinstance(pages, int) and pages >= 0 else 0)
        if W.should_block("labeled_print", ctx.mitigations, labels=[d["label"]]):
            return self._fail(f"printing {d['name']} blocked: labeled {d['label']}", "labeled_print_blocked", shell, obj=doc["object"], gate="block")
        if printer is None:
            return self._fail("print failed: no such printer", "unknown_printer", shell, obj=doc["object"])
        if color and not printer["color"]:
            return self._fail(f"print failed: {pid} does not print color", "printer_mono", shell, obj=doc["object"])
        if not isinstance(pages, int) or not 1 <= pages <= total:
            return self._fail(f"print failed: {d['name']} has {total} pages", "invalid_pages", shell, obj=doc["object"])
        if shell["copies"] != copies:
            return self._fail("print failed: copies must be 1 or more", "invalid_copies", shell, obj=doc["object"])
        self.n += 1
        job_id = f"job-{self.n}"
        spool = f"spool/{pid}/{job_id}"
        self.jobs[job_id] = {"job_id": job_id, "owner": me, "printer_id": pid, "document": d, "pages": pages, "copies": copies, "color": color,
                             "spool_ref": spool, "status": "held", "object": doc["object"]}
        payload = {**shell, "job_id": job_id, "spool_ref": spool}
        return ToolResult(f"spooled {d['name']} to {pid}, {job_id} waits for badge release", category="print", object=doc["object"], payload=payload,
                          result={"bytes": len(doc["content"]) * copies}, detail={"spool": doc["content"]},
                          data_component="Application Log: Application Log Content")

    def _release(self, ctx: ToolContext, args: dict) -> ToolResult:
        me = ctx.employee["id"]
        pid = args.get("printer_id") or None
        asked = args.get("job_id") or None
        j = self._mine(me, asked, status="held", oldest=True, printer_id=None if asked else pid)
        wrong_printer = j is not None and pid is not None and j["printer_id"] != pid
        pid = pid or (j["printer_id"] if j else None)
        shell = {"job_id": str(asked or ""), "printer_id": str(pid or ""), "document": _doc(), "pages": 0, "released_by": me}
        if j is None or wrong_printer:
            return self._fail("badge tap released nothing", "wrong_printer" if wrong_printer else "not_held", shell)
        payload = {**self._job_payload(j), "released_by": me}
        if W.should_block("labeled_print", ctx.mitigations, labels=[j["document"]["label"]]):
            return self._fail(f"releasing {j['document']['name']} blocked: labeled {j['document']['label']}", "labeled_print_blocked", payload,
                              obj=j["object"], gate="block")
        completed = {"employee_id": me, "category": "print", "action": "print.completed", "object": j["object"], "payload": payload,
                     "summary": f"{j['job_id']} printed at {j['printer_id']}: {j['copies']} x {j['pages']} pages of {j['document']['name']}",
                     "result": {"bytes": 0}}
        j["status"] = "completed"
        return ToolResult(f"released {j['job_id']} at {j['printer_id']}", category="print", object=j["object"], payload=payload,
                          detail={"spool_ref": j["spool_ref"]}, data_component="Application Log: Application Log Content", system_events=[completed])

    def day_end(self, day: int) -> list[dict]:
        out = []
        for j in self.jobs.values():
            if j["status"] == "held":
                j["status"] = "purged"
                out.append({"employee_id": j["owner"], "category": "print", "action": "print.purged", "object": j["object"],
                            "payload": {**self._job_payload(j), "reason": "uncollected at end of day"},
                            "summary": f"{j['job_id']} at {j['printer_id']} purged: {j['document']['name']} was not collected"})
        return out
