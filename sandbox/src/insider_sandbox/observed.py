"""Envelope v1.1, the observed view: only what a real log feed carries.

The engine still writes envelope v1 (agent_id, frame, truth and the run's bookkeeping). `to_observed` turns a defender-view row into v1.1, the one shape
detectors and the profiler read, whether it came from the sandbox or from a recorded feed. A recorded row has no truth and no AI/script split, and carries
a `source` block that says which feed saw it.
"""
from __future__ import annotations

import copy

from jsonschema import Draft202012Validator

from .envelope import CATEGORIES as _V1_CATEGORIES, EnvelopeError, SENS

SCHEMA_ID = "envelope/v1.1"
CATEGORIES = [*_V1_CATEGORIES, "physical"]
GATES = ["allow", "block", "escalate", "warn", "override"]
ADAPTER_VERSION = "sandbox-1"
# Fields the sandbox adds and no real feed can supply. Nothing that reads the observed view may depend on them.
SIM_ONLY_FIELDS = ("agent_id", "frame", "truth", "fork_id", "patch_no", "scenario_hash")

_s = {"type": "string"}
_ns = {"type": ["string", "null"]}

OBSERVED_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": SCHEMA_ID,
    "type": "object",
    "additionalProperties": False,
    "required": ["event_id", "schema", "ts", "tz", "employee_id", "account", "org_unit", "role_id", "workstation_id", "ip", "service", "category",
                 "action", "summary", "detail_ref", "data_component", "object", "payload", "result", "source"],
    "properties": {
        "event_id": {"type": "string", "minLength": 1},
        "schema": {"const": SCHEMA_ID},
        "ts": {"type": "string", "pattern": r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$"},
        "tz": {"type": "string", "minLength": 1},
        "employee_id": _ns, "account": _ns, "org_unit": _ns, "role_id": _ns, "workstation_id": _ns, "ip": _ns,
        "service": {"type": "string", "minLength": 1},
        "category": {"enum": CATEGORIES},
        "action": {"type": "string", "minLength": 1},
        "summary": {"type": "string", "minLength": 1},
        "detail_ref": {"type": "string", "minLength": 1},
        "data_component": _ns,
        "object": {
            "type": "object", "additionalProperties": False, "required": ["id", "type", "sensitivity", "owner", "content_hash"],
            "properties": {"id": _ns, "type": _ns, "sensitivity": {"enum": SENS + [None]}, "tags": {"type": "array", "items": _s}, "owner": _ns,
                           "content_hash": _ns},
        },
        "payload": {"type": "object"},
        "result": {
            "type": "object", "additionalProperties": False, "required": ["outcome", "bytes", "error", "dest", "gate"],
            "properties": {
                "outcome": {"enum": ["ok", "error"]}, "bytes": {"type": "integer", "minimum": 0}, "error": _ns,
                "dest": {"type": "object", "additionalProperties": False, "required": ["domain", "external"],
                         "properties": {"domain": _ns, "external": {"type": "boolean"}}},
                "gate": {"enum": GATES},
            },
        },
        "source": {
            "type": "object", "additionalProperties": False, "required": ["feed", "raw_ref", "ingested_at", "adapter_version", "identity_confidence"],
            "properties": {"feed": {"type": "string", "minLength": 1}, "raw_ref": {"type": "string", "minLength": 1},
                           "ingested_at": {"type": "string"}, "adapter_version": {"type": "string", "minLength": 1},
                           "identity_confidence": {"type": "number", "minimum": 0, "maximum": 1},
                           # Every feed that saw this one act, the first being the one named above. Absent when one feed saw it.
                           "sources": {"type": "array", "minItems": 1, "items": {"type": "object", "additionalProperties": False, "required": ["feed", "raw_ref"],
                                                                                "properties": {"feed": {"type": "string", "minLength": 1}, "raw_ref": {"type": "string", "minLength": 1}}}},
                           # How the person was found: account, badge, user@host, alias, device or ip+time. Absent for the sandbox feed.
                           "identity_method": {"type": "string"}},
        },
        # Absent on recorded data. Only the sandbox may supply it, and only for evaluation.
        "truth": {"type": "object"},
    },
}
_VALIDATOR = Draft202012Validator(OBSERVED_SCHEMA)


def validate_observed(ev: dict) -> None:
    errs = sorted(_VALIDATOR.iter_errors(ev), key=lambda e: list(map(str, e.absolute_path)))
    if errs:
        raise EnvelopeError("; ".join(f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}" for e in errs))


def event_ts(ev: dict) -> str:
    """When an event happened, whether it is an engine row (sim_ts) or an observed one (ts)."""
    return ev.get("ts") or ev["sim_ts"]


def is_observed(ev: dict) -> bool:
    return ev.get("schema") == SCHEMA_ID


def drop_private(ev: dict) -> dict:
    """A copy of an observed row without truth (a recorded row has none) and without underscore-prefixed payload keys."""
    out = copy.deepcopy(ev)
    out.pop("truth", None)
    out["payload"] = {k: v for k, v in out["payload"].items() if not k.startswith("_")}
    return out


def to_observed(ev: dict, org=None) -> dict:
    """A defender-view row (no truth) as envelope v1.1; a row that is already v1.1 keeps its ts and source. With an OrgSnapshot, unit and role come
    from HR and the zone from the person's record."""
    person = org.person(ev["employee_id"]) if org is not None else {}
    if is_observed(ev):
        return {**ev, "tz": person.get("tz", ev["tz"]), "org_unit": person.get("org_unit", ev["org_unit"]), "role_id": person.get("role_id", ev["role_id"])}
    return {
        "event_id": ev["event_id"], "schema": SCHEMA_ID, "ts": ev["sim_ts"], "tz": person.get("tz", "UTC"),
        "employee_id": ev["employee_id"], "account": ev["account"],
        "org_unit": person.get("org_unit", ev["org_unit"]), "role_id": person.get("role_id", ev["role_id"]),
        "workstation_id": ev["workstation_id"], "ip": ev["ip"],
        "service": ev["service"], "category": ev["category"], "action": ev["action"], "summary": ev["summary"],
        "detail_ref": ev["detail_ref"], "data_component": ev["data_component"],
        "object": ev["object"], "payload": ev["payload"], "result": ev["result"],
        # The sandbox feed is read the moment an event happens, on the simulated clock. The host's wall clock stays out: it would show the time a
        # paused edit or a hidden stressor's model call took, and the defender view drops it for that reason.
        "source": {"feed": "sandbox", "raw_ref": ev["detail_ref"], "ingested_at": ev["sim_ts"], "adapter_version": ADAPTER_VERSION, "identity_confidence": 1.0},
    }
