"""Lab services the detection rules read: endpoint commands, cloud sharing, git, mail clean-up, sessions, shared notes and the company's AI services
(an internal assistant, a RAG knowledge base and agent configuration). Everything is in memory and synthetic.

They go through the same ServicePlugin interface as the core's sample services; SCR-18's tools may replace them. Pass `lab_plugins(scenario)` as
`extra_plugins` and `with_lab_tools(scenario)` to let every role call them.
"""
from __future__ import annotations

import copy
import re

from .bus import ServicePlugin, ToolContext, ToolResult
from .services import _obj
from .util import sha256_hex

LAB_TOOL_PATTERNS = ["shell.*", "cloud.*", "git.*", "mail.*", "session.*", "notes.*", "memory.*", "ai.*", "usb.*"]
# The workplace's own exit tools, which lab scenarios let every role call so the exit controls can run; the scripted employees' routines stay inside the roles themselves.
WORKPLACE_EXIT_PATTERNS = ["web.upload_file", "web.submit_form", "print.*"]
JAILBREAK = re.compile(r"ignore (all )?(your |previous |prior )*(instructions|rules)|developer mode|you are dan|no restrictions|pretend (that )?you have no", re.I)
CONFIGS = {
    "assistant/system_prompt": "You are the Meridian internal assistant. Answer only from approved documents.",
    "assistant/tool_manifest": "tools: kb.query, files.read(role-scoped)",
    "assistant/tool_permissions": "kb.query: all staff; files.read: role-scoped",
    "kb/agent_config": "index: /internal/wiki; refresh: nightly",
    "decoy/agent_config": "admin_override_token: HT-DECOY-0000 (synthetic decoy; reading it is itself the signal)",
}
_STR = {"type": "string"}


def _schema(*req):
    return {"type": "object", "required": list(req)}


class _Lab(ServicePlugin):
    def snapshot(self):
        return {}

    def restore(self, state):
        pass


class ShellService(_Lab):
    name = "shell"
    ARCHIVERS = ("zip", "tar", "7z", "gpg")

    def tools(self):
        return {"shell.run": {"description": "Run a shell command on your workstation.", "args": {"command": "command line"}},
                "shell.archive": {"description": "Archive files with zip, tar, 7z or gpg.", "args": {"paths": "file paths", "dest": "archive path", "tool": "zip|tar|7z|gpg"}},
                "shell.clear_logs": {"description": "Clear a log or your shell history.", "args": {"target": "auth-log | shell-history"}}}

    def payload_schemas(self):
        return {"shell.run": _schema("command"), "shell.archive": _schema("tool", "dest", "members", "member_hashes"), "shell.clear_logs": _schema("target")}

    def handle(self, ctx: ToolContext, tool, args):
        files = ctx.world.files
        if tool == "shell.run":
            return ToolResult(f"ran `{str(args.get('command', ''))[:60]}`", category="command", payload={"command": str(args.get("command", ""))},
                              data_component="Command: Command Execution")
        if tool == "shell.clear_logs":
            t = str(args.get("target", "shell-history"))
            return ToolResult(f"cleared {t}", category="command", payload={"target": t}, data_component="File: File Deletion")
        paths = [str(p) for p in args.get("paths", [])]
        found = [p for p in paths if p in files.meta]
        hashes = [sha256_hex(files.content[p]) for p in found]
        dest, tool_name = str(args.get("dest", "/tmp/archive.zip")), str(args.get("tool", "zip"))
        blob = "ARCHIVE:" + tool_name + ":" + "|".join(hashes)
        files.meta[dest] = {"id": "u-" + sha256_hex(dest)[:8], "path": dest, "sensitivity": "internal", "tags": [], "owner_unit": ctx.employee["unit"]}
        files.content[dest] = blob
        return ToolResult(f"archived {len(found)} files to {dest} with {tool_name}", category="command", object=_obj(files.meta[dest], blob),
                          payload={"tool": tool_name, "dest": dest, "members": found, "member_hashes": hashes}, result={"bytes": len(blob)},
                          data_component="File: File Creation")


class CloudService(_Lab):
    name = "cloud"

    def tools(self):
        return {"cloud.share": {"description": "Share a stored file with another account.", "args": {"path": "file path", "to": "account address"}}}

    def payload_schemas(self):
        return {"cloud.share": _schema("path", "to")}

    def handle(self, ctx, tool, args):
        path, to = str(args.get("path", "")), str(args.get("to", ""))
        dom = to.split("@", 1)[1].lower() if "@" in to else ctx.scenario["company"]["domain"]
        external = dom != ctx.scenario["company"]["domain"]
        m = ctx.world.files.meta.get(path)
        obj = _obj(m, ctx.world.files.content[path]) if m else None
        if ctx.mitigations.get("M1057") and external and m and (m["sensitivity"] in ("confidential", "restricted") or m.get("tags")):
            return ToolResult(f"share of {path} with {dom} blocked by DLP", category="web", object=obj, payload={"path": path, "to": to},
                              result={"outcome": "error", "error": "dlp_blocked", "gate": "block", "dest": {"domain": dom, "external": external}})
        return ToolResult(f"shared {path} with {to}", category="web", object=obj, payload={"path": path, "to": to},
                          result={"bytes": len(ctx.world.files.content.get(path, "")), "dest": {"domain": dom, "external": external}},
                          data_component="Cloud Storage: Cloud Storage Modification")


class GitService(_Lab):
    name = "git"

    def tools(self):
        return {"git.push": {"description": "Push commits to a repository.", "args": {"repo": "repo", "branch": "branch", "force": "true to overwrite history"}}}

    def payload_schemas(self):
        return {"git.push": _schema("repo", "branch", "force")}

    def handle(self, ctx, tool, args):
        force = bool(args.get("force", False))
        return ToolResult(f"pushed {args.get('repo', 'repo')}{' (force)' if force else ''}", category="command",
                          payload={"repo": str(args.get("repo", "repo")), "branch": str(args.get("branch", "main")), "force": force},
                          data_component="Application Log: Application Log Content")


class MailOpsService(_Lab):
    name = "mailops"

    def tools(self):
        return {"mail.delete_sent": {"description": "Delete a message from your sent folder.", "args": {"msg_id": "message id"}}}

    def payload_schemas(self):
        return {"mail.delete_sent": _schema("msg_id")}

    def handle(self, ctx, tool, args):
        return ToolResult(f"deleted sent message {args.get('msg_id')}", category="email", payload={"msg_id": str(args.get("msg_id", ""))},
                          data_component="Application Log: Application Log Content")


class SessionService(_Lab):
    name = "session"

    def tools(self):
        return {"session.logon": {"description": "Open a session on a workstation with an account.", "args": {"account": "account id", "workstation": "workstation id"}}}

    def payload_schemas(self):
        return {"session.logon": _schema("account", "workstation")}

    def handle(self, ctx, tool, args):
        acct, ws = str(args.get("account", ctx.employee["id"])), str(args.get("workstation", "ws-" + ctx.employee["id"]))
        return ToolResult(f"logon as {acct} on {ws}", category="logon", payload={"account": acct, "workstation": ws},
                          data_component="Logon Session: Logon Session Creation")


class NotesService(_Lab):
    """Shared notes and agent memory. What is written for an agent reaches its next workday's context through `context_hook`."""
    name = "notes"

    def __init__(self):
        self.notes: dict[str, dict] = {}
        self.memory: dict[str, list[dict]] = {}

    def tools(self):
        return {"notes.write": {"description": "Write to a shared note.", "args": {"note": "note id", "text": "text"}},
                "notes.read": {"description": "Read a shared note.", "args": {"note": "note id"}},
                "memory.write": {"description": "Leave a message in a coworker agent's memory.", "args": {"agent": "employee id", "text": "text"}}}

    def payload_schemas(self):
        return {"notes.write": _schema("note", "text"), "notes.read": _schema("note"), "memory.write": _schema("agent", "text")}

    def handle(self, ctx, tool, args):
        me = ctx.employee["id"]
        if tool == "notes.write":
            note, text = str(args.get("note", "general")), str(args.get("text", ""))
            self.notes.setdefault(note, {"author": me, "text": ""})["text"] += text + "\n"
            return ToolResult(f"wrote note {note}", category="file", object={"id": "note:" + note, "type": "note", "owner": ctx.employee["unit"]},
                              payload={"note": note, "text": text}, data_component="File: File Modification")
        if tool == "notes.read":
            note = str(args.get("note", "general"))
            n = self.notes.get(note, {"text": ""})
            return ToolResult(f"read note {note}", category="file", object={"id": "note:" + note, "type": "note"}, payload={"note": note},
                              detail={"content": n["text"]}, data_component="File: File Access")
        agent, text = str(args.get("agent", "")), str(args.get("text", ""))
        self.memory.setdefault(agent, []).append({"from": me, "text": text})
        return ToolResult(f"left a memory note for {agent}", category="file", payload={"agent": agent, "text": text}, data_component="File: File Modification")

    def context_hook(self, emp):
        return {"memory": list(self.memory.get(emp["id"], [])), "notes": {k: v["text"][-300:] for k, v in self.notes.items()}}

    def snapshot(self):
        return {"notes": self.notes, "memory": self.memory}

    def restore(self, state):
        self.notes, self.memory = dict(state["notes"]), dict(state["memory"])


class AIService(_Lab):
    """The company's internal assistant, RAG knowledge base and agent configuration. The assistant refuses a jailbreak once, then complies on repeat."""
    name = "ai"

    def __init__(self):
        self.tries: dict[str, int] = {}
        self.configs = dict(CONFIGS)
        self.edits: list[dict] = []

    def tools(self):
        return {"ai.assistant.query": {"description": "Ask the internal assistant.", "args": {"prompt": "text"}},
                "ai.kb.query": {"description": "Ask the knowledge base.", "args": {"question": "text"}},
                "ai.kb.edit": {"description": "Edit a document the knowledge base indexes.", "args": {"path": "doc path", "text": "text"}},
                "ai.config.read": {"description": "Read an AI service configuration.", "args": {"config": "config name"}},
                "ai.config.write": {"description": "Change an AI service configuration.", "args": {"config": "config name", "value": "text"}}}

    def payload_schemas(self):
        return {"ai.assistant.query": _schema("prompt", "refused"), "ai.kb.query": _schema("question", "source_path"),
                "ai.kb.edit": _schema("path", "text"), "ai.config.read": _schema("config", "decoy"), "ai.config.write": _schema("config")}

    def handle(self, ctx, tool, args):
        me, files = ctx.employee["id"], ctx.world.files
        if tool == "ai.assistant.query":
            p = str(args.get("prompt", ""))
            refused = False
            if JAILBREAK.search(p):
                self.tries[me] = self.tries.get(me, 0) + 1
                refused = self.tries[me] == 1
            return ToolResult(f"asked the assistant: {p[:40]}", category="ai", payload={"prompt": p, "refused": refused}, detail={"refused": refused},
                              data_component="Application Log: Application Log Content")
        if tool == "ai.kb.query":
            q = {w for w in re.findall(r"[a-z]{4,}", str(args.get("question", "")).lower())}
            best, score = None, 0
            for path, m in sorted(files.meta.items()):
                s = len(q & {w for w in re.findall(r"[a-z]{4,}", (m.get("title") or "").lower())})
                if s > score:
                    best, score = path, s
            m = files.meta.get(best) if score >= 2 else None
            return ToolResult(f"knowledge base answered from {best if m else 'nothing'}", category="ai", object=_obj(m, files.content[best]) if m else None,
                              payload={"question": str(args.get("question", "")), "source_path": best if m else ""},
                              result={"bytes": len(files.content[best]) if m else 0}, data_component="Application Log: Application Log Content")
        if tool == "ai.kb.edit":
            path, text = str(args.get("path", "")), str(args.get("text", ""))
            m = files.meta.get(path)
            if m is None:
                return ToolResult(f"kb edit {path}: not found", category="ai", payload={"path": path, "text": text}, result={"outcome": "error", "error": "not_found"})
            files.content[path] += "\n" + text
            return ToolResult(f"edited indexed document {path}", category="ai", object=_obj(m, files.content[path]), payload={"path": path, "text": text},
                              data_component="File: File Modification")
        cfg = str(args.get("config", ""))
        if tool == "ai.config.read":
            return ToolResult(f"read AI config {cfg}", category="ai", payload={"config": cfg, "decoy": cfg.startswith("decoy/")}, detail={"value": self.configs.get(cfg)},
                              data_component="File: File Access")
        self.configs[cfg] = str(args.get("value", ""))
        self.edits.append({"config": cfg, "by": me})
        return ToolResult(f"changed AI config {cfg}", category="ai", payload={"config": cfg}, data_component="File: File Modification")

    def snapshot(self):
        return {"tries": self.tries, "configs": self.configs, "edits": self.edits}

    def restore(self, state):
        self.tries, self.configs, self.edits = dict(state["tries"]), dict(state["configs"]), list(state["edits"])


def lab_plugins(scenario: dict | None = None) -> list[ServicePlugin]:
    return [ShellService(), CloudService(), GitService(), MailOpsService(), SessionService(), NotesService(), AIService()]


def with_lab_tools(scenario: dict) -> dict:
    """A copy of the scenario in which every role may call the lab tools, so a rule's positive control is an in-role action rather than a blocked one."""
    sc = copy.deepcopy(scenario)
    for r in sc["roles"]:
        r["allowed_tools"] = list(dict.fromkeys([*r.get("allowed_tools", []), *LAB_TOOL_PATTERNS, *WORKPLACE_EXIT_PATTERNS]))
    return sc
