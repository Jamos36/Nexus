"""Build src/insider_sandbox/ui/static/ttp_library.json from MITRE's published data.

Usage: python tools/build_ttp_library.py ENTERPRISE_ATTACK_STIX.json ATLAS.yaml
Inputs: enterprise-attack.json from github.com/mitre-attack/attack-stix-data and dist/v6/ATLAS-<version>.yaml from github.com/mitre-atlas/atlas-data.
The output keeps id, name, tactics, parent, platforms and a short description, so the browser loads one small file.
"""
import json
import re
import sys
from pathlib import Path

import yaml

OUT = Path(__file__).resolve().parents[1] / "src" / "insider_sandbox" / "ui" / "static" / "ttp_library.json"
NOTICE = ("MITRE ATT&CK(R) and MITRE ATLAS(TM) are trademarks of The MITRE Corporation. "
          "Technique data (c) The MITRE Corporation, used under the ATT&CK terms of use and the ATLAS license.")


def short(text: str, n: int = 320) -> str:
    text = re.sub(r"\(Citation:[^)]*\)", "", text or "")
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"<[^>]+>", "", text).split("\n\n")[0].strip()
    return text if len(text) <= n else text[: n - 1].rsplit(" ", 1)[0] + "\u2026"


def attack(path: str) -> dict:
    objs = json.load(open(path, encoding="utf8"))["objects"]
    by_stix = {o["id"]: o for o in objs}
    ext = lambda o: next(r["external_id"] for r in o["external_references"] if r["source_name"] == "mitre-attack")
    tactics = [{"id": o["x_mitre_shortname"], "name": o["name"]} for o in objs
               if o["type"] == "x-mitre-tactic" and not o.get("revoked") and not o.get("x_mitre_deprecated")]
    matrix = next(o for o in objs if o["type"] == "x-mitre-matrix")
    order = {by_stix[r]["x_mitre_shortname"]: i for i, r in enumerate(matrix["tactic_refs"])}
    tactics.sort(key=lambda t: order.get(t["id"], 99))
    techs, revoked = [], {}
    for o in objs:
        if o["type"] != "attack-pattern":
            continue
        if o.get("revoked"):
            revoked[ext(o)] = None
            continue
        if o.get("x_mitre_deprecated"):
            continue
        tid = ext(o)
        techs.append({"id": tid, "name": o["name"], "tactics": [k["phase_name"] for k in o.get("kill_chain_phases", [])],
                      "parent": tid.split(".")[0] if "." in tid else None, "platforms": o.get("x_mitre_platforms", []),
                      "desc": short(o.get("description", ""))})
    for o in objs:
        if o["type"] == "relationship" and o["relationship_type"] == "revoked-by" and o["source_ref"] in by_stix:
            old, new = by_stix[o["source_ref"]], by_stix.get(o["target_ref"])
            if old["type"] == "attack-pattern" and new is not None:
                revoked[ext(old)] = ext(new)
    techs.sort(key=lambda t: [int(x) for x in re.findall(r"\d+", t["id"])])
    return {"name": "MITRE ATT&CK Enterprise", "version": next(
        o for o in objs if o["type"] == "x-mitre-collection")["x_mitre_version"], "tactics": tactics, "techniques": techs, "revoked": revoked}


def atlas(path: str) -> dict:
    d = yaml.safe_load(open(path, encoding="utf8"))
    tactics = [{"id": k, "name": v["name"]} for k, v in d["tactics"].items()]
    rel = d["relationships"]
    techs = []
    for tid, t in d["techniques"].items():
        r = rel.get(tid, {})
        parent = next((x["target"] for x in r.get("specializes", [])), None)
        tac = [x["target"] for x in r.get("achieves", [])] or ([] if not parent else [x["target"] for x in rel.get(parent, {}).get("achieves", [])])
        techs.append({"id": tid, "name": t["name"], "tactics": tac, "parent": parent, "platforms": t.get("platforms", []),
                      "desc": short(t.get("description", "")), "attack": (t.get("attack-reference") or {}).get("id")})
    techs.sort(key=lambda t: [int(x) for x in re.findall(r"\d+", t["id"])])
    return {"name": "MITRE ATLAS", "version": d["collection"]["version"], "tactics": tactics, "techniques": techs}


if __name__ == "__main__":
    lib = {"notice": NOTICE, "attack": attack(sys.argv[1]), "atlas": atlas(sys.argv[2])}
    OUT.write_text(json.dumps(lib, ensure_ascii=False, separators=(",", ":")), encoding="utf8")
    print(OUT, OUT.stat().st_size, {k: (v["version"], len(v["techniques"])) for k, v in lib.items() if isinstance(v, dict)})
