"""The detection registry: one entry per active technique, generated from the two pinned files.

Entry status: `rule` (a working predicate and threshold, the starters in `rules.RULES`), `placeholder` (the lab emits a data component the technique's MITRE
analytics read, so a data-component predicate is recorded but not run) or `empty`.
"""
from __future__ import annotations

import json
from pathlib import Path

from .catalogue import Catalogue
from .rules import RULES

# Data components the lab's services stamp on events (the part after the colon of envelope.data_component). The four only the endpoint
# sensor stamps (Process Creation, Script Execution, OS API Execution, Network Share Access) are left out: rules read its rows only for the
# techniques they name, so no placeholder should claim a technique on their strength.
LAB_DATA_COMPONENTS = ["File Access", "File Modification", "File Creation", "File Deletion", "Command Execution", "Logon Session Creation",
                       "Application Log Content", "Network Connection Creation", "Network Traffic Content", "User Account Modification",
                       "Drive Creation", "Cloud Storage Modification"]


def build(attack: Catalogue, atlas: Catalogue) -> dict:
    entries = []
    for cat in (attack, atlas):
        for tid, t in sorted(cat.techniques.items()):
            comps, comps_from = list(t.data_components), None
            if cat.framework == "atlas" and t.attack_reference:
                ref = attack.techniques.get(attack.resolve(t.attack_reference["id"]) or "")
                if ref:
                    comps, comps_from = list(ref.data_components), ref.id
            rule = RULES.get(tid)
            e = {"technique_id": tid, "framework": cat.framework, "name": t.name, "tactics": t.tactics, "data_components": comps,
                 "predicate": None, "threshold": None, "status": "empty", "rule_id": None, "mitigations": t.mitigations}
            if t.attack_reference:
                e["attack_reference"] = t.attack_reference
            if comps_from:
                e["data_components_from"] = comps_from
            if rule:
                e.update(predicate=rule.where, threshold={"count": rule.count, "window_minutes": rule.window_minutes, "group_by": "actor"},
                         status="rule", rule_id=rule.id, reads=rule.reads)
            else:
                hit = sorted(set(comps) & set(LAB_DATA_COMPONENTS))
                if hit:
                    e.update(predicate={"field": "data_component", "op": "regex", "value": "(^|: )(" + "|".join(hit) + ")$"}, status="placeholder")
            entries.append(e)
    missing = [r for r in RULES if r not in {e["technique_id"] for e in entries}]
    if missing:
        raise ValueError(f"starter rules for techniques that are not active in the pinned files: {missing}")
    return {"schema": "registry/v1", "attack": {"version": attack.version, "sha256": attack.sha256}, "atlas": {"version": atlas.version, "sha256": atlas.sha256},
            "notices": [attack.notice, atlas.notice], "revoked_follow": {k: v for k, v in attack.replaced_by.items() if v},
            "entries": entries}


def counts(reg: dict) -> dict:
    out: dict = {}
    for e in reg["entries"]:
        out[e["status"]] = out.get(e["status"], 0) + 1
    out["total"] = len(reg["entries"])
    return out


def save(reg: dict, path: str | Path) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(reg, indent=1), encoding="utf-8")
