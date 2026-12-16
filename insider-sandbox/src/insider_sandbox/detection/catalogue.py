"""Loaders for the pinned ATT&CK Enterprise STIX bundle and the ATLAS YAML file.

Revoked and deprecated techniques are skipped. A revoked technique's `revoked-by` link is followed (through chains) so an old id
still resolves to the technique that replaced it; a deprecated one with no replacement resolves to nothing.
ATLAS keeps its `attack-reference` links to ATT&CK. MITRE's notices travel with the catalogue.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .pins import PINS, verify

ATTACK_NOTICE = ("Used under the ATT&CK Terms of Use (https://attack.mitre.org/resources/terms-of-use/). "
                 "MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation.")
ATLAS_NOTICE = ("MITRE ATLAS is a product of The MITRE Corporation, licensed under Apache License 2.0 (https://github.com/mitre-atlas/atlas-data). "
                "ATLAS and Adversarial Threat Landscape for AI Systems are trademarks of The MITRE Corporation.")


@dataclass
class Technique:
    id: str
    framework: str  # "attack" | "atlas"
    name: str
    tactics: list[str]
    data_components: list[str] = field(default_factory=list)
    mitigations: list[str] = field(default_factory=list)
    platforms: list[str] = field(default_factory=list)
    maturity: str | None = None
    parent: str | None = None
    attack_reference: dict | None = None
    description: str = ""


@dataclass
class Catalogue:
    framework: str
    version: str
    sha256: str
    notice: str
    techniques: dict[str, Technique]
    mitigations: dict[str, dict]
    replaced_by: dict[str, str | None]  # revoked or deprecated id -> replacement id (None: deprecated with no replacement)
    skipped: dict[str, str]  # id -> "revoked" | "deprecated"
    tactics: dict[str, str]

    def resolve(self, technique_id: str) -> str | None:
        """The active id a possibly revoked id now stands for, or None."""
        seen = set()
        cur: str | None = technique_id
        while cur is not None and cur not in self.techniques:
            if cur in seen or cur not in self.replaced_by:
                return None
            seen.add(cur)
            cur = self.replaced_by[cur]
        return cur


def _ext_id(o: dict) -> str | None:
    for r in o.get("external_references", []):
        if r.get("source_name") == "mitre-attack" and r.get("external_id"):
            return r["external_id"]
    return None


def _dead(o: dict) -> bool:
    return bool(o.get("revoked") or o.get("x_mitre_deprecated"))


def load_attack(path: str | Path, sha256: str | None = None) -> Catalogue:
    sha = sha256 or PINS["attack"]["sha256"]
    verify(path, sha)
    objs = json.loads(Path(path).read_text(encoding="utf-8"))["objects"]
    by_id = {o["id"]: o for o in objs}
    coll = next(o for o in objs if o["type"] == "x-mitre-collection")
    marking = next((o for o in objs if o["type"] == "marking-definition"), None)
    statement = (marking or {}).get("definition", {}).get("statement", "")
    notice = (statement + " " if statement else "") + ATTACK_NOTICE
    tactics = {o["x_mitre_shortname"]: o["name"] for o in objs if o["type"] == "x-mitre-tactic"}

    stix_to_ext: dict[str, str] = {}
    replaced: dict[str, str | None] = {}
    skipped: dict[str, str] = {}
    for o in objs:
        if o["type"] != "attack-pattern":
            continue
        tid = _ext_id(o)
        stix_to_ext[o["id"]] = tid
        if o.get("revoked"):
            skipped[tid] = "revoked"
        elif o.get("x_mitre_deprecated"):
            skipped[tid] = "deprecated"
    for o in objs:
        if o["type"] == "relationship" and o["relationship_type"] == "revoked-by" and o["source_ref"] in stix_to_ext and o["target_ref"] in stix_to_ext:
            replaced[stix_to_ext[o["source_ref"]]] = stix_to_ext[o["target_ref"]]
    for tid in skipped:
        replaced.setdefault(tid, None)

    comp_name = {o["id"]: o["name"] for o in objs if o["type"] == "x-mitre-data-component" and not _dead(o)}
    strategy_comps: dict[str, set[str]] = {}
    for o in objs:
        if o["type"] == "x-mitre-detection-strategy" and not _dead(o):
            names = set()
            for ref in o.get("x_mitre_analytic_refs", []):
                for ls in by_id.get(ref, {}).get("x_mitre_log_source_references", []):
                    n = comp_name.get(ls.get("x_mitre_data_component_ref"))
                    if n:
                        names.add(n)
            strategy_comps[o["id"]] = names
    mitigations = {_ext_id(o): {"id": _ext_id(o), "name": o["name"], "framework": "attack"}
                   for o in objs if o["type"] == "course-of-action" and not _dead(o)}
    comps: dict[str, set[str]] = {}
    mits: dict[str, set[str]] = {}
    for o in objs:
        if o["type"] != "relationship" or _dead(o):
            continue
        tgt = stix_to_ext.get(o["target_ref"])
        if tgt is None:
            continue
        if o["relationship_type"] == "detects" and o["source_ref"] in strategy_comps:
            comps.setdefault(tgt, set()).update(strategy_comps[o["source_ref"]])
        elif o["relationship_type"] == "mitigates":
            m = by_id.get(o["source_ref"])
            if m and m["type"] == "course-of-action" and _ext_id(m) in mitigations:
                mits.setdefault(tgt, set()).add(_ext_id(m))

    techniques = {}
    for o in objs:
        if o["type"] != "attack-pattern" or _dead(o):
            continue
        tid = _ext_id(o)
        techniques[tid] = Technique(
            id=tid, framework="attack", name=o["name"],
            tactics=[tactics.get(p["phase_name"], p["phase_name"]) for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"],
            data_components=sorted(comps.get(tid, ())), mitigations=sorted(mits.get(tid, ())), platforms=list(o.get("x_mitre_platforms", [])),
            parent=tid.split(".")[0] if "." in tid else None, description=o.get("description", "")[:400])
    return Catalogue("attack", str(coll.get("x_mitre_version") or PINS["attack"]["version"]), sha, notice, techniques, mitigations, replaced, skipped,
                     dict(tactics))


def load_atlas(path: str | Path, sha256: str | None = None) -> Catalogue:
    sha = sha256 or PINS["atlas"]["sha256"]
    verify(path, sha)
    d = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    tactics = {k: v["name"] for k, v in d["tactics"].items()}
    rel = d.get("relationships", {})
    mitigations = {k: {"id": k, "name": v["name"], "framework": "atlas"} for k, v in d["mitigations"].items() if not (v.get("deprecated") or v.get("revoked"))}
    mits: dict[str, set[str]] = {}
    for mid, r in rel.items():
        if mid in mitigations:
            for m in r.get("mitigates", []):
                mits.setdefault(m["target"], set()).add(mid)
    techniques, skipped, replaced = {}, {}, {}
    for tid, t in d["techniques"].items():
        if t.get("revoked") or t.get("deprecated"):
            skipped[tid] = "revoked" if t.get("revoked") else "deprecated"
            replaced[tid] = t.get("revoked-by") or t.get("superseded-by")
            continue
        ref = t.get("attack-reference")
        techniques[tid] = Technique(
            id=tid, framework="atlas", name=t["name"],
            tactics=[tactics[a["target"]] for a in rel.get(tid, {}).get("achieves", []) if a["target"] in tactics],
            mitigations=sorted(mits.get(tid, ())), platforms=list(t.get("platforms", [])), maturity=t.get("maturity"),
            parent=tid.rsplit(".", 1)[0] if tid.count(".") == 2 else None,
            attack_reference={"id": ref["id"], "url": ref.get("url")} if ref else None, description=(t.get("description") or "")[:400])
    return Catalogue("atlas", str(d["collection"]["version"]), sha, ATLAS_NOTICE, techniques, mitigations, replaced, skipped, tactics)
