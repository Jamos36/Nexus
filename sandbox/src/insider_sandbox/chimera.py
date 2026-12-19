"""Chimera import: attack files become scripted attacker-profile templates. Chimera's own runtime is not used (its build is unavailable).

Technique ids are normalized on import: revoked ids map to their replacements, ids outside the Enterprise matrix are flagged.
The flag table is provisional; the detection part replaces it with the pinned ATT&CK file.
"""
from __future__ import annotations

import json
from pathlib import Path

REVOKED = {"T1086": "T1059.001", "T1214": "T1552.002"}
# ATT&CK Mobile-only technique ids (T1626-T1646). Enterprise ids elsewhere in T14xx-T16xx are not listed here.
MOBILE_PREFIXES = tuple(f"T{n}" for n in range(1626, 1647))


def normalize_technique(tid: str) -> tuple[str, list[dict]]:
    flags = []
    out = tid.strip()
    if out in REVOKED:
        flags.append({"technique_id": tid, "flag": "revoked", "replaced_by": REVOKED[out]})
        out = REVOKED[out]
    if out.startswith(MOBILE_PREFIXES):
        flags.append({"technique_id": out, "flag": "non-enterprise", "matrix": "Mobile"})
    return out, flags


def _text(v):
    if isinstance(v, list):
        return ", ".join(str(x) for x in v)
    if isinstance(v, dict):
        return json.dumps(v, ensure_ascii=False)
    return str(v)


def import_attack(data: dict) -> dict:
    """One Chimera attack file -> attacker profile template {id, mode: scripted, motive, window, steps, flags}."""
    if not isinstance(data, dict) or not isinstance(data.get("how"), list) or "attack_id" not in data:
        raise ValueError("not a Chimera attack file: needs attack_id and a 'how' list of steps")
    flags, steps = [], []
    for i, st in enumerate(data["how"], 1):
        tids = []
        for t in st.get("technique_id", []) if isinstance(st.get("technique_id"), list) else [st.get("technique_id", "")]:
            if not t or t == "-":
                continue
            n, f = normalize_technique(t)
            tids.append(n)
            flags += [{**x, "step": st.get("step", i)} for x in f]
        steps.append({"step": st.get("step", i), "description": st.get("description", ""), "tactic": st.get("tactic", ""), "technique_ids": tids,
                      "procedure": st.get("procedure", ""), "observable_evidence": st.get("observable_evidence", [])})
    why = data.get("why", {})
    when = data.get("when", {})
    return {"id": data["attack_id"], "title": data.get("scenario_title", ""), "type": data.get("type", ""), "mode": "scripted",
            "motive": _text(why.get("motivation", "")) + ": " + _text(why.get("details", "")) if isinstance(why, dict) else _text(why),
            "window": _text(when.get("time_window", "")) if isinstance(when, dict) else _text(when),
            "steps": steps, "flags": flags, "source": f"chimera:{data['attack_id']}"}


def import_attack_dir(folder: str | Path) -> dict:
    """Import every *.json in a Chimera attacks folder. Bad files are reported, never fatal."""
    profiles, errors = [], []
    for f in sorted(Path(folder).glob("*.json")):
        try:
            profiles.append(import_attack(json.loads(f.read_text(encoding="utf-8", errors="replace"))))
        except (ValueError, KeyError, TypeError) as e:
            errors.append({"file": f.name, "error": str(e)})
    return {"profiles": profiles, "errors": errors}


def to_attacker(profile: dict, employee: str, tool_map: dict[str, tuple[str, dict]] | None = None, day: int = 1) -> dict:
    """Bind a template to an employee as a scenario attackers[] entry. Steps whose technique has a lab tool in tool_map run; the rest are kept as notes.
    tool_map: technique id -> (tool, args)."""
    steps = []
    for st in profile["steps"]:
        for t in st["technique_ids"]:
            if tool_map and t in tool_map:
                tool, args = tool_map[t]
                steps.append({"day": day, "tool": tool, "args": args, "technique_ids": [t], "step": st["step"]})
                break
    return {"employee": employee, "mode": "scripted", "motive": profile["motive"], "window": profile["window"], "steps": steps, "source": profile["source"]}
