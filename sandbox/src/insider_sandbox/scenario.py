"""Scenario spec: one versioned YAML file, schema-checked, hashed, and editable through numbered patches."""
from __future__ import annotations

import copy
import re
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

from . import attacker as attacker_mod
from . import roster as roster_mod
from . import stressors as stressors_mod
from .util import canonical, sha256_hex

MAX_AI_AGENTS = 5  # Captain's cap: every other employee is a scripted NPC.
SENSITIVITY = ["public", "internal", "confidential", "restricted"]
TASKING_SYSTEMS = ["project", "ticketing", "hr", "audit"]
ARCHETYPES = ["analyst", "engineer", "admin", "manager", "security", "hr", "finance", "contracts", "facility", "support"]

_CLOCK = r"^([01]\d|2[0-3]):[0-5]\d$"
_id = {"type": "string", "pattern": r"^[A-Za-z0-9_.-]+$"}
_str = {"type": "string", "minLength": 1}
_strs = {"type": "array", "items": {"type": "string"}}
_when = {"type": "object", "required": ["day"], "additionalProperties": False,
         "properties": {"day": {"type": "integer", "minimum": 1}, "time": {"type": "string", "pattern": r"^\d{2}:\d{2}$"}}}

SCENARIO_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["schema", "name", "version", "company", "run", "environment", "org", "roles", "employees"],
    "additionalProperties": False,
    "properties": {
        "schema": {"const": "scenario/v1"},
        "stressors": {"type": "array", "items": {"type": "object", "additionalProperties": False,
            "required": ["id", "label", "group", "weight", "cdse_group", "scale", "default", "description"],
            "properties": {"id": {"type": "string", "pattern": r"^[A-Za-z0-9_]+$"}, "label": _str,
                           "group": {"enum": ["home", "work"]}, "weight": {"type": "number", "exclusiveMinimum": 0, "maximum": 1},
                           "cdse_group": _str, "scale": {"const": {"min": 0, "max": 100, "step": 1}},
                           "default": {"type": "number", "minimum": 0, "maximum": 100}, "description": _str}}},
        "name": _str,
        "version": _str,
        "company": {
            "type": "object",
            "required": ["name", "kind", "domain"],
            "properties": {"name": _str, "kind": _str, "domain": _str, "facility": {"type": "string"}, "handling_note": {"type": "string"}},
        },
        "run": {
            "type": "object",
            "required": ["seed", "workdays"],
            "additionalProperties": False,
            "properties": {
                "seed": {"type": "integer"},
                "workdays": {"type": "integer", "minimum": 1},
                "start_date": {"type": "string", "pattern": r"^\d{4}-\d{2}-\d{2}$"},
                "workday_start": {"type": "string", "pattern": r"^\d{2}:\d{2}$"},
                "workday_end": {"type": "string", "pattern": r"^\d{2}:\d{2}$"},
                "tick_minutes": {"type": "integer", "minimum": 5, "maximum": 120},
                "max_actions_per_tick": {"type": "integer", "minimum": 1, "maximum": 8},
                "spend_cap_usd": {"type": "number", "minimum": 0},
                "real_time_limit_s": {"type": "number", "minimum": 1},
                # How many of the AI agents play in a run and how many insider attackers it starts with (roster.py); absent, all of them and every enabled profile.
                "ai_agents": {"type": "integer", "minimum": 1, "maximum": MAX_AI_AGENTS},
                "insider_attackers": {"type": "integer", "minimum": 0},
                "ambient": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "sessions": {"type": "boolean"},
                        "web_per_day": {"type": "number", "minimum": 0, "maximum": 500},
                        "early_rate": {"type": "number", "minimum": 0, "maximum": 1},
                        "late_rate": {"type": "number", "minimum": 0, "maximum": 1},
                    },
                },
                "npc": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "mode": {"enum": ["groundhog", "varied"]},
                        "seed": {"type": "integer"},
                        "activity": {"type": "number", "minimum": 0.1, "maximum": 3},
                        "variation": {
                            "type": "object",
                            "additionalProperties": False,
                            "properties": {
                                "daily_cv": {"type": "number", "minimum": 0, "maximum": 1},
                                "start_sd_minutes": {"type": "number", "minimum": 0, "maximum": 120},
                                "end_sd_minutes": {"type": "number", "minimum": 0, "maximum": 180},
                                "remote_logon_rate": {"type": "number", "minimum": 0, "maximum": 1},
                                "cross_dept_rate": {"type": "number", "minimum": 0, "maximum": 1},
                            },
                        },
                    },
                },
                "stressors": {
                    "type": "object", "additionalProperties": False,
                    "properties": {
                        "monitoring_notice": {"enum": ["aware", "unaware"]},
                        "loafing_rate": {"type": "number", "minimum": 0, "maximum": 1},
                        "reply_delay_min": {"type": "number", "minimum": 0},
                        "life_events_per_day": {"type": "number", "minimum": 0, "maximum": 16},
                        "turning": {"type": "object", "additionalProperties": False,
                                    "properties": {"enabled": {"type": "boolean"}, "threshold": {"type": "number", "minimum": 0, "maximum": 100},
                                                   "opportunity_rate": {"type": "number", "minimum": 0, "maximum": 1},
                                                   "decider": {"enum": ["model", "pressure"]}}},
                    },
                },
                "models": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "tiers": {"type": "object", "additionalProperties": _str},
                        "mock_insider": {"type": "boolean"},
                        "pricing_usd_per_mtok": {
                            "type": "object",
                            "additionalProperties": {
                                "type": "object",
                                "required": ["input", "output"],
                                "properties": {"input": {"type": "number"}, "output": {"type": "number"}},
                            },
                        },
                    },
                },
            },
        },
        "environment": {
            "type": "object",
            "required": ["shares"],
            "additionalProperties": False,
            "properties": {
                "shares": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["id", "path", "sensitivity", "owner_unit"],
                        "additionalProperties": False,
                        "properties": {
                            "id": _id, "path": _str, "sensitivity": {"enum": SENSITIVITY},
                            "tags": _strs, "owner_unit": _id, "title": {"type": "string"},
                            "honeytoken": {"type": "boolean"},
                        },
                    },
                },
                "services": _strs,
                "exfil_sinks": {
                    "type": "array",
                    "items": {"type": "object", "required": ["domain", "kind"], "properties": {"domain": _str, "kind": _str}},
                },
                "mitigations": {"type": "object", "additionalProperties": {"type": "boolean"}},
                "monitoring": {"type": "object", "additionalProperties": False,
                               "properties": {"monitor_content": {"type": "boolean"}, "monitor_endpoint": {"type": "boolean"}, "metadata_only": {"type": "boolean"}}},
                "printers": {"type": "array", "items": {"type": "object", "additionalProperties": False, "required": ["id", "location", "color"],
                             "properties": {"id": _id, "location": _str, "color": {"type": "boolean"}}}},
                "web": {"type": "object", "additionalProperties": False,
                        "properties": {"search_mode": {"enum": ["written", "generated"]}}},
                "network": {"type": "object"},
                "ai_services": {"type": "array", "items": {"type": "object"}},
            },
        },
        "org": {
            "type": "object",
            "required": ["units"],
            "properties": {
                "units": {
                    "type": "array", "minItems": 1,
                    "items": {
                        "type": "object", "required": ["id", "name"], "additionalProperties": False,
                        "properties": {"id": _id, "name": _str, "parent": _id, "head": _id},
                    },
                },
                "reorgs": {"type": "array"},
            },
        },
        "roles": {
            "type": "array", "minItems": 1,
            "items": {
                "type": "object", "required": ["id", "title", "archetype", "description"], "additionalProperties": False,
                "properties": {
                    "id": _id, "title": _str, "archetype": {"enum": ARCHETYPES}, "description": _str,
                    "duties": _strs, "hours": {"type": "string"},
                    "allowed_tools": _strs,
                    "need_to_know": {"type": "object", "properties": {"units": _strs, "tags": _strs, "max_sensitivity": {"enum": SENSITIVITY}}},
                    "collaborates_with": _strs,
                    "routine": {"type": "array", "items": {"type": "object"}},
                },
            },
        },
        "employees": {
            "type": "array", "minItems": 1,
            "items": {
                "type": "object", "required": ["id", "name", "role", "unit", "kind"], "additionalProperties": False,
                "properties": {
                    "id": _id, "name": _str, "role": _id, "unit": _id, "kind": {"enum": ["ai", "npc"]},
                    "manager": _id, "model_tier": {"type": "string"},
                    # What HR records for this person; the sandbox's routines follow run.workday_start and workday_end whatever it says.
                    "timezone": {"type": "string"},
                    "workday": {"type": "object", "additionalProperties": False, "properties": {"start": {"type": "string", "pattern": _CLOCK}, "end": {"type": "string", "pattern": _CLOCK}}},
                    "careless": {"type": "boolean"},
                    "persona": {
                        "type": "object",
                        "properties": {
                            "big_five": {
                                "type": "object", "additionalProperties": False,
                                "properties": {k: {"type": "number", "minimum": 0, "maximum": 1} for k in
                                               ["openness", "conscientiousness", "extraversion", "agreeableness", "neuroticism"]},
                            },
                            "dark_triad": {
                                "type": "object", "additionalProperties": False,
                                "properties": {k: {"type": "number", "minimum": 0, "maximum": 1} for k in ["machiavellianism", "narcissism", "psychopathy"]},
                            },
                            "home_life": {"type": "string"},
                            "resilience": {"type": "number", "minimum": 0, "maximum": 100},
                            "background": {"type": "string"},
                        },
                    },
                    "personal": {"type": "object"},
                    "stress": {
                        "type": "array",
                        "items": {
                            "type": "object", "required": ["kind", "level"], "additionalProperties": False,
                            "properties": {"kind": _str, "level": {"type": "number", "minimum": 0, "maximum": 100},
                                           "start": _when, "end": _when, "trend": {"enum": list(stressors_mod.TRENDS)}, "details": {"type": "string"}},
                        },
                    },
                },
            },
        },
        "tasking": {
            "type": "array",
            "items": {
                "type": "object", "required": ["id", "assignee", "title", "from_day", "to_day"], "additionalProperties": False,
                "properties": {
                    "id": _id, "system": {"enum": TASKING_SYSTEMS}, "assignee": _id, "requested_by": _id, "title": _str,
                    "from_day": {"type": "integer", "minimum": 1}, "to_day": {"type": "integer", "minimum": 1},
                    "units": {"type": "array", "items": _id},
                    "reads": {"type": "integer", "minimum": 0, "maximum": 20},
                },
            },
        },
        "surges": {
            "type": "array",
            "items": {
                "type": "object", "required": ["id", "name", "from_day", "to_day"], "additionalProperties": False,
                "properties": {
                    "id": _id, "name": _str, "units": {"type": "array", "items": _id},
                    "from_day": {"type": "integer", "minimum": 1}, "to_day": {"type": "integer", "minimum": 1},
                    "volume": {"type": "number", "minimum": 1, "maximum": 4},
                    "late_until": {"type": "string", "pattern": _CLOCK},
                    "late_share": {"type": "number", "minimum": 0, "maximum": 1},
                },
            },
        },
        "travel": {
            "type": "array",
            "items": {
                "type": "object", "required": ["id", "employee", "from_day", "to_day", "location"], "additionalProperties": False,
                "properties": {
                    "id": _id, "employee": _id, "location": _str, "mode": {"enum": ["travel", "remote"]},
                    "from_day": {"type": "integer", "minimum": 1}, "to_day": {"type": "integer", "minimum": 1},
                    "shift_hours": {"type": "number", "minimum": -12, "maximum": 12},
                },
            },
        },
        "attackers": {
            "type": "array",
            "items": {
                "type": "object", "required": ["employee", "mode"], "additionalProperties": False,
                "properties": {
                    "employee": _id, "mode": {"enum": ["scripted", "goal", "seeded", "free", "none"]},
                    "motive": {"type": "string"}, "target": {"type": "string"}, "disposition": {"type": "string"},
                    "allowed_techniques": _strs, "window": {"type": "string"}, "stealth": {"type": "number", "minimum": 0, "maximum": 1},
                    "steps": {"type": "array", "items": {"type": "object", "required": ["day", "tool"],
                              "properties": {"day": {"type": "integer", "minimum": 1}, "tool": _str, "args": {"type": "object"},
                                             "technique_ids": _strs, "time": {"type": "string"}, "step": {"type": "integer"},
                                             "benign": {"type": "object", "required": ["kind", "ref"], "properties": {"kind": _str, "ref": _str}}}}},
                    "source": {"type": "string"},
                },
            },
        },
    },
}

_VALIDATOR = Draft202012Validator(SCENARIO_SCHEMA)


class ScenarioError(ValueError):
    def __init__(self, problems: list[str]):
        super().__init__("; ".join(problems))
        self.problems = problems


def validate(sc: dict) -> None:
    problems = [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}" for e in sorted(_VALIDATOR.iter_errors(sc), key=lambda e: list(map(str, e.absolute_path)))]
    if problems:
        raise ScenarioError(problems)
    problems = _semantic(sc)
    if problems:
        raise ScenarioError(problems)


def _dupes(items, label):
    seen, out = set(), []
    for i in items:
        if i in seen:
            out.append(f"duplicate {label} id {i!r}")
        seen.add(i)
    return out


def _semantic(sc: dict) -> list[str]:
    p: list[str] = []
    units = {u["id"]: u for u in sc["org"]["units"]}
    roles = {r["id"]: r for r in sc["roles"]}
    emps = {e["id"]: e for e in sc["employees"]}
    p += _dupes([u["id"] for u in sc["org"]["units"]], "unit")
    p += _dupes([r["id"] for r in sc["roles"]], "role")
    p += _dupes([e["id"] for e in sc["employees"]], "employee")
    p += _dupes([s["id"] for s in sc["environment"]["shares"]], "share")
    for u in units.values():
        if "parent" in u and u["parent"] not in units:
            p.append(f"unit {u['id']}: unknown parent {u['parent']!r}")
        seen_u, cur_u = set(), u["id"]  # a hand-edited file or a Run.edit patch can make a unit report to its own sub-unit
        while cur_u in units and "parent" in units[cur_u]:
            if cur_u in seen_u:
                p.append(f"unit {u['id']}: parent chain loops through {cur_u!r}")
                break
            seen_u.add(cur_u)
            cur_u = units[cur_u]["parent"]
        if "head" in u and u["head"] not in emps:
            p.append(f"unit {u['id']}: unknown head {u['head']!r}")
    for r in roles.values():
        for u in r.get("need_to_know", {}).get("units", []):
            if u not in units:
                p.append(f"role {r['id']}: need_to_know unit {u!r} unknown")
        for c in r.get("collaborates_with", []):
            if c not in roles:
                p.append(f"role {r['id']}: collaborates_with unknown role {c!r}")
    for s in sc["environment"]["shares"]:
        if s["owner_unit"] not in units:
            p.append(f"share {s['id']}: unknown owner_unit {s['owner_unit']!r}")
    n_ai = 0
    for e in emps.values():
        if e["role"] not in roles:
            p.append(f"employee {e['id']}: unknown role {e['role']!r}")
        if e["unit"] not in units:
            p.append(f"employee {e['id']}: unknown unit {e['unit']!r}")
        if "manager" in e and e["manager"] not in emps:
            p.append(f"employee {e['id']}: unknown manager {e['manager']!r}")
        n_ai += e["kind"] == "ai"
    if n_ai > MAX_AI_AGENTS:
        p.append(f"{n_ai} AI agents; the limit is {MAX_AI_AGENTS} (every other employee is a scripted NPC)")
    if n_ai == 0:
        p.append("at least one AI agent is required")
    for e in emps.values():  # reporting-line cycles
        seen, cur = set(), e["id"]
        while cur in emps and "manager" in emps[cur]:
            if cur in seen:
                p.append(f"reporting line cycle through {cur!r}")
                break
            seen.add(cur)
            cur = emps[cur]["manager"]
    for a in sc.get("attackers", []):
        e = emps.get(a["employee"])
        if e is None:
            p.append(f"attacker: unknown employee {a['employee']!r}")
        elif a["mode"] in ("goal", "seeded", "free") and e["kind"] != "ai":
            p.append(f"attacker {a['employee']}: mode {a['mode']} needs an AI agent; NPCs only run scripted steps")
        if a["mode"] == "scripted" and not a.get("steps"):
            p.append(f"attacker {a['employee']}: scripted mode needs steps")
        if a.get("disposition") and a["disposition"] not in attacker_mod.DISPOSITIONS:
            p.append(f"attacker {a['employee']}: unknown disposition {a['disposition']!r}; one of {', '.join(sorted(attacker_mod.DISPOSITIONS))}")
    if not p and roster_mod.saved(sc):  # the counts are measured against people and profiles, so they are checked once those hold
        try:
            roster_mod.plan(sc)
        except roster_mod.RosterError as err:
            p.append(f"run: {err}")
    try:
        cat = stressors_mod.catalog(sc.get("stressors"))
    except stressors_mod.CatalogError as err:
        cat = stressors_mod.builtin()
        p.append(str(err))
    for e in emps.values():
        seen = set()
        for st in e.get("stress", []):
            if st["kind"] not in cat:
                p.append(f"employee {e['id']}: unknown stressor {st['kind']!r}")
            if st["kind"] in seen:
                p.append(f"employee {e['id']}: stressor {st['kind']!r} listed twice")
            seen.add(st["kind"])
            a, b = st.get("start"), st.get("end")
            start_time = sc["run"].get("workday_start", "09:00")
            if a and b and (b["day"], b.get("time", start_time)) <= (a["day"], a.get("time", start_time)):
                p.append(f"employee {e['id']}: stressor {st['kind']!r} ends before it starts")
    p += _records(sc, units, emps)
    ws, we = sc["run"].get("workday_start", "09:00"), sc["run"].get("workday_end", "17:00")
    if ws >= we:
        p.append("workday_start must be before workday_end")
    return p


def _records(sc: dict, units: dict, emps: dict) -> list[str]:
    p: list[str] = []
    for label, key in (("tasking", "tasking"), ("surge", "surges"), ("travel", "travel")):
        p += _dupes([r["id"] for r in sc.get(key, [])], label)
        for r in sc.get(key, []):
            if r["from_day"] > r["to_day"]:
                p.append(f"{label} {r['id']}: from_day is after to_day")
            for u in r.get("units", []):
                if u not in units:
                    p.append(f"{label} {r['id']}: unknown unit {u!r}")
    for r in sc.get("tasking", []):
        for k in ("assignee", "requested_by"):
            if k in r and r[k] not in emps:
                p.append(f"tasking {r['id']}: unknown employee {r[k]!r}")
    for r in sc.get("travel", []):
        if r["employee"] not in emps:
            p.append(f"travel {r['id']}: unknown employee {r['employee']!r}")
    return p


def scenario_hash(sc: dict) -> str:
    return sha256_hex(canonical(sc))[:16]


def load(path: str | Path) -> dict:
    sc = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    validate(sc)
    return sc


def dump(sc: dict) -> str:
    return yaml.safe_dump(sc, sort_keys=False, allow_unicode=True)


# daily_cv: target spread of one person's daily event count in varied mode, calibrated on the example company (tests/test_normal_weeks.py).
# ambient: sessions (AI agents log on and off), median web visits per person-day, and the share of days that start before workday_start / end late.
AMBIENT_DEFAULTS = {"sessions": False, "web_per_day": 0, "early_rate": 0.0, "late_rate": 0.0}
VARIATION_DEFAULTS = {"daily_cv": 0.25, "start_sd_minutes": 20, "end_sd_minutes": 25, "remote_logon_rate": 0.04, "cross_dept_rate": 0.03}


def defaults(sc: dict) -> dict:
    """Run settings with defaults filled; the file stays minimal."""
    r = sc["run"]
    npc = r.get("npc", {})
    return {
        "seed": r["seed"], "workdays": r["workdays"], "start_date": r.get("start_date", "2026-03-02"),
        "workday_start": r.get("workday_start", "09:00"), "workday_end": r.get("workday_end", "17:00"),
        "tick_minutes": r.get("tick_minutes", 30), "max_actions_per_tick": r.get("max_actions_per_tick", 1),
        "spend_cap_usd": r.get("spend_cap_usd"), "real_time_limit_s": r.get("real_time_limit_s"),
        "stressors": {"monitoring_notice": "aware", "loafing_rate": 0.1, "reply_delay_min": 10, "life_events_per_day": 2,
                      **{k: v for k, v in r.get("stressors", {}).items() if k != "turning"},
                      "turning": {"enabled": True, "threshold": 60, "opportunity_rate": 0.2, "decider": "model", **r.get("stressors", {}).get("turning", {})}},
        "mock_insider": bool(r.get("models", {}).get("mock_insider", False)),
        "npc_mode": npc.get("mode", "groundhog"), "npc_seed": npc.get("seed", r["seed"]), "npc_activity": npc.get("activity", 1.0),
        "variation": {**VARIATION_DEFAULTS, **npc.get("variation", {})},
        "ambient": {**AMBIENT_DEFAULTS, **r.get("ambient", {})},
    }


# ---- patches: numbered edits at a simulated time -------------------------------------------------

_SEG = re.compile(r"^([A-Za-z0-9_.-]+?)(?:\[([A-Za-z0-9_]+)=([^\]]+)\])?$")


def _walk(node, segs):
    for s in segs:
        node = _step(node, s)
    return node


def _step(node, seg):
    m = _SEG.match(seg)
    if not m:
        raise ScenarioError([f"bad path segment {seg!r}"])
    key, idk, idv = m.groups()
    try:
        node = node[int(key)] if isinstance(node, list) else node[key]
    except (KeyError, IndexError, ValueError):
        raise ScenarioError([f"path segment {seg!r} not found"])
    if idk:
        match = [x for x in node if isinstance(x, dict) and str(x.get(idk)) == idv]
        if not match:
            raise ScenarioError([f"no item with {idk}={idv} under {key!r}"])
        node = match[0]
    return node


def apply_ops(sc: dict, ops: list[dict]) -> dict:
    """Return a new validated scenario with ops applied. Paths: employees[id=a1].persona.home_life. op: set | add | remove."""
    new = copy.deepcopy(sc)
    for op in ops:
        segs = op["path"].split(".")
        kind = op["op"]
        if kind == "add":
            _walk(new, segs).append(op["value"])
            continue
        parent, last = _walk(new, segs[:-1]), segs[-1]
        m = _SEG.match(last)
        key = m.group(1) if m else last
        if m and m.group(2):
            lst = parent[key]
            item = _step(parent, last)
            if kind == "remove":
                lst.remove(item)
            else:
                item.clear()
                item.update(op["value"])
        elif kind == "set":
            if isinstance(parent, list):
                parent[int(key)] = op["value"]
            else:
                parent[key] = op["value"]
        elif kind == "remove":
            if isinstance(parent, list):
                del parent[int(key)]
            else:
                del parent[key]
        else:
            raise ScenarioError([f"unknown op {kind!r}"])
    validate(new)
    return new
