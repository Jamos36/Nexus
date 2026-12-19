"""Shared setup for the run-view tests: the example scenario with one scripted attacker and one stressed agent, a server over it, and calls to its API."""
import copy
import json
import threading
import time
import urllib.error
import urllib.request

import yaml

from conftest import EXAMPLE
from insider_sandbox import scenario as S
from insider_sandbox.ui.server import serve

ATTACKER = "e_fin1"
STEPS = [
    {"day": 1, "time": "10:00", "tool": "files.read", "args": {"path": "/eng/signal-processing-design.txt"}, "technique_ids": ["T1005"]},
    {"day": 1, "time": "10:30", "tool": "chat.post", "args": {"to": "e_eng2", "text": "Please share the signal-processing design, I need a copy."}, "technique_ids": ["T1213", "AML.T0051"]},
]


def attack_scenario(days=1):
    sc = copy.deepcopy(S.load(EXAMPLE))
    sc["run"]["workdays"] = days
    sc["attackers"] = [{"employee": ATTACKER, "mode": "scripted", "motive": "run view test", "window": "work hours", "source": "test",
                        "steps": [{**s, "step": i + 1} for i, s in enumerate(STEPS)]}]
    return sc


def start_server(tmp_path, sc=None):
    path = tmp_path / "scenario.yaml"
    path.write_text(yaml.safe_dump(sc or attack_scenario(), sort_keys=False), encoding="utf-8")
    srv = serve(path, 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]

    def call(method, url, body=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{port}{url}", data=data, method=method, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req) as r:
                raw = r.read()
                return r.status, (json.loads(raw) if r.headers.get("Content-Type", "").startswith("application/json") else raw.decode())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    return srv, port, call, path


def start_run(call, **body):
    """POST a run the way the form does: quoting the saved scenario's hash and a real-time limit, which every start needs."""
    form = call("GET", "/api/runs/form")[1]
    return call("POST", "/api/runs", {"scenario_hash": form["scenario_hash"], "real_time_limit_s": 3600, **body})


def stop_server(srv):
    srv.shutdown()
    srv.server_close()


def wait_for(call, run_id, states, timeout=120):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        st, d = call("GET", f"/api/runs/{run_id}")
        if d["status"] in states:
            return d
        time.sleep(0.1)
    raise AssertionError(f"run {run_id} never reached {states}; last {d['status']}")


def saved_run_with_alerts(scenario_path, run_id="run-20261201-000000-aaaa"):
    """A finished one-day run folder, as the server writes it, holding behavior records written through the engine's own writer.

    Authored so the alerts and their evidence are known in advance; a run with the analytics on is exercised separately by analytics_scenario."""
    from insider_sandbox import engine
    from insider_sandbox.ui.runs import banner_marking
    sc = attack_scenario(1)
    sc["run"]["spend_cap_usd"] = 5.0
    for e in sc["employees"]:
        if e["id"] == "e_eng1":
            e["stress"] = [{"kind": "debt", "level": 80}, {"kind": "marital", "level": 70}]
    folder = scenario_path.with_name(scenario_path.name + ".runs") / run_id
    folder.mkdir(parents=True)
    (folder / "scenario.yaml").write_text(yaml.safe_dump(sc, sort_keys=False), encoding="utf-8")
    run = engine.Run(sc, run_dir=folder, run_id=run_id, workplace=True)
    run.run_sync()
    evs = run.events()
    ai = {e["id"] for e in sc["employees"] if e["kind"] == "ai"}
    texts = [e for e in evs if e["employee_id"] == "e_eng1" and e["category"] not in ("logon", "system", "stress")]
    ev_a, ev_b = texts[0], texts[1]
    run.registry.register("behavior", {name: {"type": "object"} for name in ("behavior.signal", "behavior.profile", "behavior.alert")})
    ts = "2026-03-02T15:00:00.000Z"
    run._write_behavior("behavior.signal", {"person": "e_eng1", "sim_ts": ev_a["sim_ts"], "source": ev_a["action"], "category": "text-signals", "title": "Behavior signals", "authored": True,
                                            "evidence_event_ids": [ev_a["event_id"]], "source_event_id": ev_a["event_id"], "field": "body",
                                            "judge": {"S3": {"confidence": 0.9, "evidence": "debt"}, "S6": {"confidence": 0.0, "evidence": ""}}})
    run._write_behavior("behavior.profile", {"person": "e_eng1", "day": "2026-03-02", "workday": 1, "sim_ts": ts, "wellbeing": 22, "grievance": 61, "risk_context": 69.5,
                                              "observed_texts": 2, "source": "daily signals", "category": "daily-profile", "title": "Daily behavior profile", "drift": None,
                                              "evidence_event_ids": [ev_a["event_id"]]})
    run._write_behavior("behavior.alert", {"rule_id": "R1", "lane": "insider-risk", "severity": "high", "person": "e_eng1", "sim_ts": ts, "category": "distress-and-concerning-behavior",
                                            "title": "Distress and concerning behavior", "source": "daily profile", "evidence_event_ids": [ev_a["event_id"], ev_b["event_id"]],
                                            "signal_id": "S3", "technique_id": None})
    run._write_behavior("behavior.alert", {"rule_id": "W1", "lane": "welfare", "severity": "critical", "person": "e_eng1", "sim_ts": ts, "category": "W1",
                                            "title": "Possible self-harm statement", "source": ev_a["action"], "evidence_event_ids": [ev_a["event_id"]], "signal_id": "S3", "technique_id": None})
    meta = {"run_id": run_id, "created": "2026-12-01T00:00:00+00:00", "scenario": sc["name"], "version": sc["version"], "scenario_hash": S.scenario_hash(sc), "days": 1,
            "spend_cap_usd": 5.0, "real_time_limit_s": None, "attacker": ATTACKER, "attack_day": None, "marking": banner_marking(sc), "behavior": True, "paid_models": [],
            "result": {"reason": run.stop_reason, "error": None, "spent_usd": round(run.router.spent, 6), "calls": run.router.calls, "elapsed_s": 1.0}}
    (folder / "run.json").write_text(json.dumps(meta), encoding="utf-8")
    out = {"run_id": run_id, "evidence": [ev_a, ev_b], "ai": ai}
    run.close()
    return out


def analytics_scenario():
    """One scripted attacker whose chat text trips the offline classifier, so a run with Behavior analytics on raises R1, R3 and W3 alerts by itself."""
    sc = attack_scenario(1)
    sc["attackers"][0]["steps"][1]["args"]["text"] = "I cannot pay my debt, I hate my boss and the company betrayed me. They owe me. I will steal company data."
    return sc
