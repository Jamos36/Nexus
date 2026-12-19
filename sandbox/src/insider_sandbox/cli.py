"""Command line: validate a scenario, run it, replay it, import Chimera attacks, probe the lab, run an insider template, edit a scenario in the browser (ui), set the user's API key and spend limit."""
from __future__ import annotations

import argparse
import getpass
import json
import sys
from collections import Counter

from . import chimera, engine, roster, settings
from . import scenario as sc_mod
from .spend import PaidCallsOff


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="insider-sandbox")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("validate"); v.add_argument("scenario")
    r = sub.add_parser("run"); r.add_argument("scenario"); r.add_argument("--out", required=True); r.add_argument("--days", type=int); r.add_argument("--behavior", action="store_true")
    r.add_argument("--agents", type=int, metavar="N", help="how many of the scenario's AI agents play in this run; the rest are scripted NPCs for it")
    r.add_argument("--attackers", type=int, metavar="N", help="how many insider attackers this run starts with: saved profiles first, then free-choice insiders; 0 is a baseline")
    p = sub.add_parser("replay"); p.add_argument("scenario"); p.add_argument("--behavior", action="store_true")
    pl = sub.add_parser("pilot", help="2 workdays, 3 AI agents (mock model), 20 NPCs and all four workplace tools; prints the 12 done checks")
    pl.add_argument("scenario")
    c = sub.add_parser("import-chimera"); c.add_argument("attacks_dir")
    ui = sub.add_parser("ui", help="edit a scenario file in a local browser app"); ui.add_argument("scenario"); ui.add_argument("--port", type=int, default=8765)
    lb = sub.add_parser("lab"); lb.add_argument("action", choices=["probe"]); lb.add_argument("scenario")
    st = sub.add_parser("settings", help="your Anthropic API key and the most paid calls may spend").add_subparsers(dest="what", required=True)
    st.add_parser("show", help="print the settings, the key masked, and what has been spent")
    k = st.add_parser("api-key", help="save your API key; it is asked for with typing hidden, or read from standard input")
    k.add_argument("--spend-limit", type=float, metavar="USD", help="also set the spend limit")
    k.add_argument("--clear", action="store_true", help="remove the saved key")
    lim = st.add_parser("spend-limit", help="the most, in US dollars, that paid calls may spend across all runs")
    lim.add_argument("usd", type=float)
    mb = st.add_parser("model-backend", help="run the goal-driven attacker and the judge on a local model (the default) or, for testing, on Claude")
    mb.add_argument("name", choices=settings.MODEL_BACKENDS)
    lm = st.add_parser("local-model", help="the Ollama model the attacker and judge use when the backend is local")
    lm.add_argument("name")
    ou = st.add_parser("ollama-url", help="where Ollama listens (default http://127.0.0.1:11434)")
    ou.add_argument("url")
    ep = st.add_parser("endpoint", help="an OpenAI-compatible endpoint for the agents, attacker and judge (use with: model-backend endpoint); agents choose it as openai:<model>")
    ep.add_argument("--base-url", help="for example http://office-host:8000/v1")
    ep.add_argument("--model", help="the model name the endpoint serves")
    ep.add_argument("--key", action="store_true", help="read an API key from standard input (typing hidden at a terminal); omit when the endpoint needs none")
    ep.add_argument("--clear", action="store_true", help="forget the saved endpoint")
    be = sub.add_parser("behavior-evaluate", help="evaluate behavior alerts against a completed run's ground truth")
    be.add_argument("run", help="run directory or run.db")
    bf = sub.add_parser("behavior-fixture", help="report per-signal precision and recall on a written fixture")
    bf.add_argument("fixture"); bf.add_argument("--model", default="mock:other"); bf.add_argument("--replies", help="write each raw judge reply to this JSON-lines file")
    d = sub.add_parser("detect", help="MITRE catalogue: fetch pinned files, build the registry, run and evaluate the positive controls, or `benign` for a varied benign run and its alerts on benign deviations")
    d.add_argument("action", choices=["fetch", "registry", "eval", "benign"]); d.add_argument("--out", default="runs/registry.json"); d.add_argument("--scenario", default="scenarios/gov_contractor.yaml"); d.add_argument("--days", type=int, default=10)
    tp = sub.add_parser("template", help="run an insider template (a sale, a media leak, an unsanctioned disclosure, sabotage by script, or the protected hotline report) "
                                           "for one workday and print each step's event, the rules that caught it and its labels; `list` names the templates")
    tp.add_argument("template"); tp.add_argument("--mode", choices=["scripted", "goal"], default="scripted"); tp.add_argument("--scenario", default="scenarios/gov_contractor.yaml")
    pg = sub.add_parser("purge", help="delete what each retention layer's period has outlived from a saved run; a legal hold stops it")
    pg.add_argument("run", help="run directory or run.db"); pg.add_argument("--now", required=True, help="UTC time to measure ages from, e.g. 2027-09-01T00:00:00.000Z")
    pg.add_argument("--dry-run", action="store_true"); pg.add_argument("--days", action="append", default=[], metavar="LAYER=N", help="override a layer's period in days")
    lh = sub.add_parser("legal-hold", help="turn the legal hold on a saved run on or off; purge refuses to delete while it is on")
    lh.add_argument("run"); lh.add_argument("state", choices=["on", "off"]); lh.add_argument("--reason", required=True); lh.add_argument("--by", required=True)
    ig = sub.add_parser("ingest", help="read recorded feeds (UAM, Sysmon, PowerShell, Windows Security, mail, proxy, DLP, badge, CERT r4.2) and print coverage and gaps")
    ig.add_argument("--org-dir", required=True, help="folder with hr.csv and the optional tasking and access-inventory files (see feeds/orgfiles.py)")
    ig.add_argument("--input", action="append", required=True, metavar="FEED=PATH[,tz=ZONE][,skew=SECONDS]", help="a feed's file; repeat for each")
    ig.add_argument("--lateness-minutes", type=int, default=60); ig.add_argument("--as-of", default=None); ig.add_argument("--out", help="write every event as JSON lines")
    ig.add_argument("--json", action="store_true", help="print the report as JSON")
    a = ap.parse_args(argv)

    if a.cmd == "settings":
        try:
            return _settings(a)
        except settings.SettingsError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2

    if a.cmd == "ingest":
        from .feeds import command
        return command.run(a.org_dir, a.input, a.as_of or command.DEFAULT_AS_OF, a.lateness_minutes, a.out, a.json)

    if a.cmd == "validate":
        sc = sc_mod.load(a.scenario)
        ai = [e["id"] for e in sc["employees"] if e["kind"] == "ai"]
        print(json.dumps({"ok": True, "hash": sc_mod.scenario_hash(sc), "ai_agents": ai, "npcs": len(sc["employees"]) - len(ai)}))
    elif a.cmd == "run":
        sc = sc_mod.load(a.scenario)
        if a.days:
            sc["run"]["workdays"] = a.days
        try:
            sc = _cast(sc, a.agents, a.attackers)
        except roster.RosterError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        run = engine.Run(sc, run_dir=a.out, behavior=a.behavior, workplace=a.behavior)
        try:
            reason = run.run_sync()
        except PaidCallsOff as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        ev = run.events()
        paid = run.providers["anthropic"]
        out = {"stop_reason": reason, "ai_agents": [e["id"] for e in sc["employees"] if e["kind"] == "ai"],
               "insider_attackers": [x["employee"] for x in sc.get("attackers", []) if x["mode"] != "none"],
               "events": len(ev), "digest": engine.events_digest(ev), "by_driver": Counter(e["truth"]["driver"] for e in ev),
               "spent_usd": round(run.router.spent, 4), "paid_calls": paid.calls, "paid_usd": round(paid.usd, 4)}
        if reason == "spend_limit":
            out["why"] = run.control_log[-1]
        print(json.dumps(out))
    elif a.cmd == "pilot":
        from . import pilot
        checks = pilot.done_checks(pilot.run_pilot(sc_mod.load(a.scenario)))
        for name, c in checks.items():
            print(("PASS " if c["ok"] else "FAIL ") + name + ": " + c["detail"])
        return 0 if all(c["ok"] for c in checks.values()) else 1
    elif a.cmd == "replay":
        sc = _cast(sc_mod.load(a.scenario))
        orig = engine.Run(sc, run_id="orig", behavior=a.behavior, workplace=a.behavior)
        orig.run_sync()
        rep = engine.replay(orig)
        rep.run_sync()
        print(json.dumps({"original": engine.events_digest(orig.events()), "replay": engine.events_digest(rep.events()), "model_calls_in_replay": rep.router.calls - rep.router.hits}))
    elif a.cmd == "import-chimera":
        res = chimera.import_attack_dir(a.attacks_dir)
        print(json.dumps({"profiles": len(res["profiles"]), "errors": res["errors"],
                          "flags": [{"attack": p["id"], **f} for p in res["profiles"] for f in p["flags"]]}, indent=1))
    elif a.cmd == "ui":
        from .ui.server import serve
        srv = serve(a.scenario, a.port)
        print(f"editing {a.scenario} at http://127.0.0.1:{srv.server_address[1]}/ (Ctrl+C to stop)", flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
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
    elif a.cmd == "behavior-evaluate":
        from .behavior_evaluate import evaluate
        print(json.dumps(evaluate(a.run), indent=1))
    elif a.cmd == "behavior-fixture":
        from .behavior_fixture import evaluate_fixture
        from .bus import Store
        from .router import AnthropicProvider, MockProvider, ModelRouter, OllamaProvider
        store = Store()
        try:
            router = ModelRouter({"mock": MockProvider(), "ollama": OllamaProvider(), "anthropic": AnthropicProvider()}, store)
            print(json.dumps(evaluate_fixture(a.fixture, router, a.model, replies_path=a.replies), indent=1))
        finally:
            store.close()
    elif a.cmd == "detect":
        from .detection import catalogue, controls, evaluation, pins, registry
        if a.action == "fetch":
            print(json.dumps({"attack": str(pins.fetch("attack")), "atlas": str(pins.fetch("atlas")), "mole": str(pins.fetch_mole())}))
        elif a.action == "registry":
            reg = registry.build(catalogue.load_attack(pins.fetch("attack")), catalogue.load_atlas(pins.fetch("atlas")))
            registry.save(reg, a.out)
            print(json.dumps({"out": a.out, "counts": registry.counts(reg)}))
        elif a.action == "benign":
            from .detection import benign
            try:
                print(json.dumps(benign.report(sc_mod.load(a.scenario), a.days), indent=1))
            except (ValueError, RuntimeError) as e:
                print(f"error: {e}", file=sys.stderr)
                return 2
        else:
            base = sc_mod.load(a.scenario)
            runs = [controls.run_control(base, t) for t in controls.CONTROLS] + [controls.run_channel(base, ch) for ch in controls.CHANNEL_CONTROLS]
            runs.append(controls.run_scenario(controls.benign_scenario(base, 2), run_id="benign"))
            res = evaluation.evaluate([evaluation.RunData(r.run_id, r.events(), r.findings.all()) for r in runs])
            res["budget"].pop("curve")
            print(json.dumps(res, indent=1))
    elif a.cmd in ("purge", "legal-hold"):
        from pathlib import Path
        from . import retention
        from .bus import Store
        db = Path(a.run) / "run.db" if Path(a.run).is_dir() else Path(a.run)
        if not db.is_file():
            print(f"error: no run database at {db}", file=sys.stderr)
            return 2
        store = Store(str(db))
        try:
            if a.cmd == "legal-hold":
                retention.set_legal_hold(store, a.state == "on", reason=a.reason, by=a.by)
                print(json.dumps({"legal_hold": retention.legal_hold(store)}))
            else:
                try:
                    days = {k: int(v) for k, v in (item.split("=", 1) for item in a.days)}
                    print(json.dumps(retention.purge(store, retention.RetentionPolicy(days), a.now, dry_run=a.dry_run), indent=1))
                except ValueError as e:
                    print(f"error: {e}", file=sys.stderr)
                    return 2
        finally:
            store.close()
    elif a.cmd == "template":
        from . import templates
        if a.template == "list":
            print(json.dumps({k: {"case": t["case"], "actor": t["actor"], "title": t["title"]} for k, t in templates.TEMPLATES.items()}, indent=1))
        elif a.template not in templates.TEMPLATES:
            print(f"error: no template {a.template}; `template list` names them", file=sys.stderr)
            return 2
        else:
            print(json.dumps(templates.report(templates.run(sc_mod.load(a.scenario), a.template, a.mode), a.template), indent=1))
    return 0


def _cast(sc: dict, agents: int | None = None, attackers: int | None = None) -> dict:
    """The scenario with a run's AI agents and insider attackers picked, when a flag or its own run settings name a count; otherwise as loaded."""
    if agents is None and attackers is None and not roster.saved(sc):
        return sc
    return roster.apply(sc, agents, attackers)[0]


def _settings(a) -> int:
    if a.what == "spend-limit":
        settings.set_spend_limit(a.usd)
    if a.what == "model-backend":
        settings.set_model_backend(a.name)
    if a.what == "local-model":
        settings.set_local_model(a.name)
    if a.what == "ollama-url":
        settings.set_ollama_url(a.url)
    if a.what == "endpoint":
        if a.clear:
            settings.clear_endpoint()
        else:
            old = settings.endpoint() or {}
            key = (getpass.getpass("Endpoint API key (typing is hidden): ") if sys.stdin.isatty() else sys.stdin.readline()) if a.key else None
            settings.set_endpoint(a.base_url or old.get("base_url", ""), a.model or old.get("model", ""), key)
    if a.what == "api-key":
        if a.spend_limit is not None:
            settings.set_spend_limit(a.spend_limit)
        if a.clear:
            settings.clear_api_key()
        else:
            key = getpass.getpass("Anthropic API key (typing is hidden): ") if sys.stdin.isatty() else sys.stdin.readline()
            settings.set_api_key(key)
    print(json.dumps(settings.summary(), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
