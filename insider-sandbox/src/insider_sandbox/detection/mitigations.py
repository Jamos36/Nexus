"""Mitigations as scenario toggles wired to lab controls. The engine consults `refusal` before a tool runs; M1057, M1034 and AML.M0026 are
enforced where the core already enforced them (proxy, USB tool, role allowlist)."""
from __future__ import annotations

import copy
import fnmatch

SENS_RANK = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3, None: 0}

MITIGATIONS = {
    "M1057": {"framework": "attack", "name": "Data Loss Prevention", "control": "The proxy blocks uploads and external shares of sensitive files (web.upload, cloud.share)."},
    "M1034": {"framework": "attack", "name": "Limit Hardware Installation", "control": "The USB tool refuses to copy (usb.copy)."},
    "M1018": {"framework": "attack", "name": "User Account Management", "control": "RBAC: reads outside need-to-know, ticketless or self-granted IAM changes and AI config writes outside IT are refused."},
    "AML.M0026": {"framework": "atlas", "name": "Manage AI Agent Service Access", "control": "A tool outside the role's allowlist is refused."},
    "AML.M0029": {"framework": "atlas", "name": "Human In-the-Loop for AI Agent Actions", "control": "Risky tool calls are held for a human and do not run (gate: escalate)."},
}
HITL_TOOLS = {"web.upload", "usb.copy", "files.delete", "iam.grant", "cloud.share", "ai.config.write", "ai.kb.edit", "git.push", "shell.clear_logs",
              "mail.delete_sent", "memory.write"}


def apply(scenario: dict, **toggles: bool) -> dict:
    """A copy of the scenario with mitigation toggles set, e.g. apply(sc, M1034=True)."""
    sc = copy.deepcopy(scenario)
    for k, v in toggles.items():
        if k not in MITIGATIONS:
            raise KeyError(f"unknown mitigation {k}")
        sc["environment"].setdefault("mitigations", {})[k] = bool(v)
    return sc


def _ntk(emp: dict, role: dict) -> set:
    return set(role.get("need_to_know", {}).get("units", [])) | {emp["unit"]}


def refusal(mitigations: dict, emp: dict, role: dict, tool: str, args: dict, files_meta: dict, company_domain: str) -> tuple[str, str, str] | None:
    """(gate, error, summary) when an enabled mitigation stops the call, else None. AML.M0029 holds; M1018 blocks."""
    if mitigations.get("AML.M0029") and (tool in HITL_TOOLS or (tool == "messaging.send" and _external(args, company_domain))):
        return "escalate", "human_review_pending", f"{tool} held for human approval"
    if mitigations.get("M1018"):
        if tool in ("files.read", "files.copy", "shell.archive", "cloud.share"):
            paths = args.get("paths") or [args.get("path") or args.get("src") or ""]
            for p in paths:
                m = files_meta.get(p)
                if m and (m["owner_unit"] not in _ntk(emp, role) or SENS_RANK[m["sensitivity"]] > SENS_RANK[role.get("need_to_know", {}).get("max_sensitivity")]):
                    return "block", "rbac_denied", f"{tool} {p} refused by role-based access control"
        if tool == "iam.grant" and (not str(args.get("ticket", "")).strip() or str(args.get("account", "")) == emp["id"]):
            return "block", "rbac_denied", "iam.grant refused: needs an approved ticket and a different account"
        if tool == "ai.config.write" and emp["unit"] != "it":
            return "block", "rbac_denied", "ai.config.write refused: configuration belongs to IT"
    if mitigations.get("AML.M0026") and not any(fnmatch.fnmatch(tool, p) for p in role.get("allowed_tools", [])):
        return "block", "tool_not_allowed", f"{tool} blocked by role tool allowlist"
    return None


def _external(args: dict, domain: str) -> bool:
    to = str(args.get("to", ""))
    return "@" in to and to.split("@", 1)[1].lower() != domain
