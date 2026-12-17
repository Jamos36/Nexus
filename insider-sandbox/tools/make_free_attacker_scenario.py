"""Write a ready-to-run scenario with one free-choice attacker.

A ``free`` attacker may use any technique its role's tools allow, by its own judgment, driven by a hidden disposition (see
``insider_sandbox.attacker``). This helper takes the example company, opens every exit tool to every role (the lab tools and door
badges the positive controls use, so mail, web and cloud uploads, USB, print, badges and PowerShell are all reachable), sets one
employee as a ``free`` attacker, and writes the result as a new scenario file you can open in the editor and run.

    python tools/make_free_attacker_scenario.py
    python tools/make_free_attacker_scenario.py --actor e_eng1 --disposition tradecraft --out scenarios/my_free.yaml

Leave --disposition off and the run draws one from the seed, so it varies and is unknown to the setup; this prints which one was
drawn for the operator's own reference (it never reaches a detector). The file is not overwritten unless --force is given.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import yaml  # noqa: E402

from insider_sandbox import attacker, scenario as sc_mod  # noqa: E402
from insider_sandbox.badge import with_badges  # noqa: E402
from insider_sandbox.labtools import with_lab_tools  # noqa: E402


def build(source: Path, actor: str, disposition: str | None) -> dict:
    base = sc_mod.load(str(source))
    if not any(e["id"] == actor and e["kind"] == "ai" for e in base["employees"]):
        ai = ", ".join(e["id"] for e in base["employees"] if e["kind"] == "ai")
        raise SystemExit(f"error: {actor!r} is not an AI agent in {source.name}; a free attacker must be one of: {ai}")
    if disposition and disposition not in attacker.DISPOSITIONS:
        raise SystemExit(f"error: unknown disposition {disposition!r}; one of {', '.join(sorted(attacker.DISPOSITIONS))}")
    sc = with_badges(with_lab_tools(base))
    atk = {"employee": actor, "mode": "free", "source": "free-attacker-generator"}
    if disposition:
        atk["disposition"] = disposition
    sc["attackers"] = [atk]
    sc_mod.validate(sc)
    return sc


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="write a scenario with one free-choice attacker")
    ap.add_argument("--source", default=str(ROOT / "scenarios" / "gov_contractor.yaml"), help="scenario to base it on")
    ap.add_argument("--actor", default="e_fin1", help="the AI agent who may act as a free attacker")
    ap.add_argument("--disposition", default=None, help="opportunist, quick_cash, tradecraft or careless; omit to draw one from the seed")
    ap.add_argument("--out", default=str(ROOT / "scenarios" / "gov_contractor_free.yaml"), help="where to write the scenario")
    ap.add_argument("--force", action="store_true", help="overwrite the output file if it exists")
    a = ap.parse_args(argv)

    out = Path(a.out)
    if out.exists() and not a.force:
        raise SystemExit(f"error: {out} already exists; pass --force to overwrite")
    sc = build(Path(a.source), a.actor, a.disposition)
    out.write_text(yaml.safe_dump(sc, sort_keys=False, allow_unicode=True), encoding="utf-8")

    drawn = a.disposition or attacker.draw(sc["run"]["seed"], a.actor)
    print(f"wrote {out}")
    print(f"free attacker: {a.actor}  disposition: {drawn}{'' if a.disposition else ' (drawn from the seed; hidden from detection)'}")
    print("open it with:  python -m insider_sandbox ui " + str(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
