"""Command line: validate a scenario, run it, replay it, import Chimera attacks, probe the lab."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter

from . import chimera, engine
from . import scenario as sc_mod


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="insider-sandbox")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("validate"); v.add_argument("scenario")
    r = sub.add_parser("run"); r.add_argument("scenario"); r.add_argument("--out", required=True); r.add_argument("--days", type=int)
    p = sub.add_parser("replay"); p.add_argument("scenario")
    c = sub.add_parser("import-chimera"); c.add_argument("attacks_dir")
    lb = sub.add_parser("lab"); lb.add_argument("action", choices=["probe"]); lb.add_argument("scenario")
    a = ap.parse_args(argv)

    if a.cmd == "validate":
        sc = sc_mod.load(a.scenario)
        ai = [e["id"] for e in sc["employees"] if e["kind"] == "ai"]
        print(json.dumps({"ok": True, "hash": sc_mod.scenario_hash(sc), "ai_agents": ai, "npcs": len(sc["employees"]) - len(ai)}))
    elif a.cmd == "run":
        sc = sc_mod.load(a.scenario)
        if a.days:
            sc["run"]["workdays"] = a.days
        run = engine.Run(sc, run_dir=a.out)
        reason = run.run_sync()
        ev = run.events()
        print(json.dumps({"stop_reason": reason, "events": len(ev), "digest": engine.events_digest(ev), "by_driver": Counter(e["truth"]["driver"] for e in ev),
                          "spent_usd": round(run.router.spent, 4)}))
    elif a.cmd == "replay":
        sc = sc_mod.load(a.scenario)
        orig = engine.Run(sc, run_id="orig")
        orig.run_sync()
        rep = engine.replay(orig)
        rep.run_sync()
        print(json.dumps({"original": engine.events_digest(orig.events()), "replay": engine.events_digest(rep.events()), "model_calls_in_replay": rep.router.calls - rep.router.hits}))
    elif a.cmd == "import-chimera":
        res = chimera.import_attack_dir(a.attacks_dir)
        print(json.dumps({"profiles": len(res["profiles"]), "errors": res["errors"],
                          "flags": [{"attack": p["id"], **f} for p in res["profiles"] for f in p["flags"]]}, indent=1))
    elif a.cmd == "lab":
        from .lab import Lab
        sc = sc_mod.load(a.scenario)
        lab = Lab("cli", [e["id"] for e in sc["employees"] if e["kind"] == "ai"])
        try:
            lab.up()
            first = lab.agents[0]
            print(json.dumps({"probe": lab.probe(first), "audit_violations": lab.audit()}))
        finally:
            lab.down()
    return 0


if __name__ == "__main__":
    sys.exit(main())
