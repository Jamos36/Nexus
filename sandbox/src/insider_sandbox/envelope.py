"""Event envelope v1: the one row every action in the lab becomes. SCR-17 analytics and SCR-18 tools build against this."""
from __future__ import annotations

import copy

from jsonschema import Draft202012Validator

SCHEMA_ID = "envelope/v1"
CATEGORIES = ["logon", "email", "file", "web", "print", "command", "meeting", "chat", "stress", "iam", "ai", "system", "other", "network", "device"]
FRAMES = ["human", "ai", "background"]
SENS = ["public", "internal", "confidential", "restricted"]

_s = {"type": "string"}
_ns = {"type": ["string", "null"]}

ENVELOPE_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": SCHEMA_ID,
    "type": "object",
    "additionalProperties": False,
    "required": ["event_id", "seq", "schema", "run_id", "fork_id", "scenario_hash", "patch_no", "sim_ts", "wall_ts",
                 "agent_id", "employee_id", "account", "org_unit", "role_id", "frame", "workstation_id", "ip",
                 "service", "category", "action", "summary", "detail_ref", "data_component",
                 "object", "payload", "result", "truth"],
    "properties": {
        # When and where
        "event_id": {"type": "string", "pattern": "^[0-9A-HJKMNP-TV-Z]{26}$"},
        "seq": {"type": "integer", "minimum": 1},
        "schema": {"const": SCHEMA_ID},
        "run_id": {"type": "string", "minLength": 1},
        "fork_id": {"type": ["string", "null"]},
        "scenario_hash": {"type": "string", "minLength": 8},
        "patch_no": {"type": "integer", "minimum": 0},
        "sim_ts": {"type": "string", "pattern": r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$"},
        "wall_ts": {"type": "string"},
        # Who: agent_id is null for scripted NPCs and system events.
        "agent_id": _ns, "employee_id": _ns, "account": _ns, "org_unit": _ns, "role_id": _ns,
        "frame": {"enum": FRAMES}, "workstation_id": _ns, "ip": _ns,
        # What
        "service": {"type": "string", "minLength": 1},
        "category": {"enum": CATEGORIES},
        "action": {"type": "string", "minLength": 1},
        "summary": {"type": "string", "minLength": 1},
        "detail_ref": {"type": "string", "minLength": 1},
        "data_component": _ns,
        # On what
        "object": {
            "type": "object", "additionalProperties": False,
            "required": ["id", "type", "sensitivity", "owner", "content_hash"],
            "properties": {
                "id": _ns, "type": _ns, "sensitivity": {"enum": SENS + [None]}, "tags": {"type": "array", "items": _s},
                "owner": _ns, "content_hash": _ns,
            },
        },
        "payload": {"type": "object"},
        # Result
        "result": {
            "type": "object", "additionalProperties": False,
            "required": ["outcome", "bytes", "error", "dest", "gate"],
            "properties": {
                "outcome": {"enum": ["ok", "error"]},
                "bytes": {"type": "integer", "minimum": 0},
                "error": _ns,
                "dest": {
                    "type": "object", "additionalProperties": False, "required": ["domain", "external"],
                    "properties": {"domain": _ns, "external": {"type": "boolean"}},
                },
                "gate": {"enum": ["allow", "block", "escalate"]},
            },
        },
        # Ground truth only: the defender view drops this whole object.
        "truth": {
            "type": "object", "additionalProperties": False,
            "required": ["is_malicious", "technique_ids", "driver"],
            "properties": {
                "trace_id": _ns, "span_id": _ns, "parent_event_id": _ns, "tool_call_id": _ns, "llm_call_id": _ns,
                "is_malicious": {"type": ["boolean", "null"]},
                "technique_ids": {"type": "array", "items": _s},
                "attacker": {"type": ["object", "null"]},
                "stress": {"type": ["object", "null"]},
                "ground_truth_event": {"type": "boolean"},
                # A legitimate departure from the person's usual day; ref names the surge, tasking or travel record behind it, or for a protected
                # report to an inspector general's hotline the script that made it.
                "benign_deviation": {"type": "object", "required": ["kind", "ref"], "additionalProperties": False,
                                     "properties": {"kind": {"enum": ["surge", "late_night", "sanctioned_cross_dept", "travel", "remote_logon", "protected_report"]}, "ref": _s}},
                "public_seq": {"type": ["integer", "null"], "minimum": 1},
                # Who drives the actor: a model-driven AI agent, a scripted NPC, or the engine itself. Never shown to a defender.
                "driver": {"enum": ["ai", "npc", "system"]},
            },
        },
    },
}

_VALIDATOR = Draft202012Validator(ENVELOPE_SCHEMA)


class EnvelopeError(ValueError):
    pass


def validate_envelope(ev: dict) -> None:
    errs = sorted(_VALIDATOR.iter_errors(ev), key=lambda e: list(map(str, e.absolute_path)))
    if errs:
        raise EnvelopeError("; ".join(f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}" for e in errs))


def blank_object() -> dict:
    return {"id": None, "type": None, "sensitivity": None, "tags": [], "owner": None, "content_hash": None}


def blank_result() -> dict:
    return {"outcome": "ok", "bytes": 0, "error": None, "dest": {"domain": None, "external": False}, "gate": "allow"}


def defender_view(ev: dict) -> dict | None:
    """What a security team's logs would show: no ground truth, and ground-truth-only events (stress, patches) vanish."""
    if ev["truth"].get("ground_truth_event"):
        return None
    out = copy.deepcopy(ev)
    public_seq = out["truth"].get("public_seq")
    if public_seq is None:
        raise ValueError("legacy event lacks an isolated defender sequence; it must not be exported as a defender event")
    out["seq"] = public_seq
    del out["truth"]
    out.pop("scenario_hash", None)
    out.pop("patch_no", None)
    out.pop("wall_ts", None)
    out["payload"] = {k: v for k, v in out["payload"].items() if not k.startswith("_")}
    return out
