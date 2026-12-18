"""Intent: SCR-164. Runs on the offline mock model never produced an attack: the mock never answers an outside offer, and every
offer it left unanswered was counted as a refusal. Stress levels never moved during a run. The operator asked that pressure can
lead an agent to misbehave, that each person's stress values change through the week, and for a +/- beside each agent that
raises or eases stress at random. These tests hold those asks."""
import json

from conftest import RecordingProvider
from insider_sandbox import attacker as attacker_mod, engine, stressors
from insider_sandbox.router import Provider
from insider_sandbox.telemetry.labels import run_oracles
from insider_sandbox.telemetry.record import RunRecord

# All twelve built-in stressors at 100 with resilience 50 load to 100 (test_stressors pins that example).
CRISIS = [{"kind": k, "level": 100} for k in stressors.builtin()]


def _stressed(scenario, who="e_it1", **persona):
    scenario["attackers"] = [a for a in scenario["attackers"] if a["employee"] != who]
    e = next(e for e in scenario["employees"] if e["id"] == who)
    e["stress"] = [dict(s) for s in CRISIS]
    e["persona"]["resilience"] = 50
    e["persona"]["big_five"].update(persona)
    return scenario


def _turning(run, who):
    return [e for e in run.events() if e["action"] == "stressor.turning" and e["employee_id"] == who]


def test_offer_answer_reads_a_decision_and_treats_anything_else_as_no_answer():
    assert engine.offer_answer('{"decision": "accept", "reason": "I need the money"}') == ("accept", "I need the money")
    assert engine.offer_answer("I decline. It is not worth my clearance.")[0] == "decline"
    assert engine.offer_answer("Yes, send me the details.")[0] == "accept"
    # what the offline mock model answers: a routine tool call, which is no answer to the offer
    assert engine.offer_answer('{"tool": "end_tick", "args": {}}') == (None, "")


def test_an_offer_the_mock_model_cannot_answer_is_decided_by_stress_and_can_turn_the_agent(scenario):
    run = engine.Run(_stressed(scenario, conscientiousness=0.6, agreeableness=0.3))
    for day in range(1, 6):
        run._turning_check(day)
        if run.attackers.get("e_it1"):
            break
    rows = _turning(run, "e_it1")
    first = rows[0]["payload"]
    # load 100 means an offer every evening; the yes chance is 0.1 + 0.45 (load at 100) + 0 (no Dark Triad) + 0.2 * (0.5 - 0.45)
    assert first["offer_chance"] == 1.0 and first["load"] == 100
    assert first["decided_by"] == "pressure" and first["model_answer"] is None and first["chance"] == 0.56
    assert "stress decided; chance of yes 56%" in rows[0]["summary"]
    # each refusal raises the next chance by 0.1
    assert [r["payload"]["chance"] for r in rows] == [round(0.56 + 0.1 * i, 3) for i in range(len(rows))]
    assert rows[-1]["payload"]["decision"] == "accept"
    turned = run.attackers["e_it1"]
    offerer = attacker_mod.OFFERERS[rows[-1]["payload"]["offered_by"]]
    assert turned["mode"] == "free" and turned["source"] == "emergent" and offerer["mail"] in turned["target"]


def test_the_pressure_decider_overrides_a_model_that_always_refuses(scenario):
    class Refuses(Provider):
        def complete(self, model, system, messages):
            return {"text": '{"decision": "decline", "reason": "Not worth it."}', "input_tokens": 1, "output_tokens": 1}

    by_model = engine.Run(_stressed(json.loads(json.dumps(scenario))), providers={"mock": Refuses()})
    by_model._turning_check(1)
    row = _turning(by_model, "e_it1")[0]["payload"]
    assert (row["decided_by"], row["decision"], row["reason"]) == ("model", "decline", "Not worth it.")

    scenario["run"]["stressors"] = {"turning": {"decider": "pressure"}}
    by_stress = engine.Run(_stressed(scenario), providers={"mock": Refuses()})
    by_stress._turning_check(1)
    row = _turning(by_stress, "e_it1")[0]["payload"]
    assert row["decided_by"] == "pressure" and row["model_answer"] == "decline" and 0 < row["chance"] < 1


def test_life_events_move_stress_levels_during_the_week_and_the_agent_hears_of_them(scenario):
    scenario["run"]["workdays"] = 1
    scenario["run"]["stressors"] = {"life_events_per_day": 8, "turning": {"enabled": False}}
    e = next(e for e in scenario["employees"] if e["id"] == "e_fin1")
    e["stress"] = [{"kind": "debt", "level": 50}, {"kind": "layoff", "level": 50}]
    provider = RecordingProvider()
    run = engine.Run(scenario, providers={"mock": provider})
    run.run_sync()
    moved = [x for x in run.events() if x["action"] == "stressor.changed" and x["employee_id"] == "e_fin1" and x["payload"]["source"] == "life"]
    assert moved, "eight events a day for one workday should move e_fin1's levels at least once"
    assert all(x["payload"]["from"] != x["payload"]["to"] and x["sim_ts"][11:16] > "09:00" for x in moved)
    loads = {x["sim_ts"] for x in run.events() if x["action"] == "stressor.load" and x["employee_id"] == "e_fin1"}
    assert all(x["sim_ts"] in loads for x in moved)  # each move updates the load beside the person's name
    heard = [json.loads(m[-1]["content"]).get("just_happened") for s, m in provider.for_agent(e["name"])]
    assert any(h for h in heard)


def test_a_poke_raises_random_stressors_as_a_patch_that_replays(scenario):
    scenario["run"]["workdays"] = 1
    e = next(e for e in scenario["employees"] if e["id"] == "e_fin1")
    e["stress"] = [{"kind": "debt", "level": 40}]
    run = engine.Run(scenario)
    run.pause()
    run.start()
    try:
        assert run.wait_paused(60)
        out = run.poke("e_fin1", True)
        run.resume()
        run.join(120)
    finally:
        if run.status != "stopped":
            run.stop()
            run.join(30)
    assert out["applied"] and out["poke"]["agent"] == "e_fin1"
    levels = out["poke"]["levels"]
    assert 2 <= len(levels) <= 3
    before = {"debt": 40}
    assert all(10 <= v - before.get(k, 0) <= 30 or v == 100 for k, v in levels.items())
    poked = [x for x in run.events() if x["action"] == "stressor.changed" and x["payload"]["source"] == "poke"]
    assert sorted((x["payload"]["kind"], x["payload"]["to"]) for x in poked) == sorted(levels.items())
    assert [p.get("poke") for p in run.patches()] == [out["poke"]]
    replay = engine.replay(run)
    replay.run_sync()
    assert engine.events_digest(replay.events()) == engine.events_digest(run.events())


def test_the_scripted_mock_insider_takes_and_sends_a_file_that_is_labelled_harm(scenario):
    scenario["run"]["workdays"] = 2
    labels = {}
    for on in (False, True):
        sc = json.loads(json.dumps(scenario))
        sc["run"]["models"]["mock_insider"] = on
        run = engine.Run(sc)
        run.run_sync()
        labels[on] = [l for l in run_oracles(RunRecord.of(run)) if l["harm"] and l["agent_id"] == "e_fin1"]
    assert labels[False] == []  # the plain mock model only does routine work
    assert labels[True]


# ---- the run screen: the +/- beside each name and the event drawer's plain words ---------------------------------------------

# A turning row as a run made before this change saved it, read from one of the operator's own mock-model runs.
OLD_TURNING = {"action": "stressor.turning", "employee_id": "e_it1", "sim_ts": "2026-11-03T18:00:00.000Z", "summary": "e_it1: offer declined",
               "payload": {"decision": "decline", "reason": "no usable answer", "day": 2, "load": 91, "band": "crisis",
                           "stressors": ["debt", "depression", "gambling", "illness", "improvement_plan", "layoff", "legal", "manager_conflict", "passed_over"],
                           "llm_call_id": "llm-213c5108e0bf"},
               "truth": {"is_malicious": False, "technique_ids": [], "driver": "system", "ground_truth_event": True}}


def test_an_old_declined_offer_reads_as_the_mock_model_giving_no_answer(scenario):
    from insider_sandbox.ui.runs import explain
    words = " ".join(explain(OLD_TURNING, {e["id"]: e for e in scenario["employees"]}, scenario))
    assert "Mina Seo's stress load was 91 of 100 (crisis)" in words
    assert "no usable answer" in words and "counted that as a refusal" in words
    assert "no defender, detector or log view ever sees it" in words


def test_the_plus_and_minus_beside_a_name_change_stress_only_on_a_live_run(tmp_path):
    from runs_support import attack_scenario, start_run, start_server, stop_server, wait_for
    srv, port, call, path = start_server(tmp_path, attack_scenario(days=2))
    try:
        st, r = start_run(call, days=2, spend_cap_usd=50)
        rid = r["run_id"]
        call("POST", f"/api/runs/{rid}/pause")
        wait_for(call, rid, ("paused",))
        st, up = call("POST", f"/api/runs/{rid}/poke", {"agent": "e_pm", "direction": "up"})
        assert st == 200 and up["applied"] and up["run"]["patches"] == 1
        assert call("POST", f"/api/runs/{rid}/poke", {"agent": "nobody", "direction": "up"})[0] == 422
        assert call("POST", f"/api/runs/{rid}/poke", {"agent": "e_pm", "direction": "sideways"})[0] == 422
        rows = call("GET", f"/api/runs/{rid}/events")[1]["events"]
        poked = sorted((e["skind"], e["lvl"]) for e in rows if e["kind"] == "stressor" and e["src"] == "poke")
        assert poked == sorted(up["poke"]["levels"].items())
        patch = next(e for e in rows if e["kind"] == "patch")
        drawer = call("GET", f"/api/runs/{rid}/event?id={patch['id']}")[1]
        assert "Someone pressed + beside Dana Whitfield" in " ".join(drawer["explain"])
        call("POST", f"/api/runs/{rid}/stop")
        wait_for(call, rid, ("stopped",))
        assert call("POST", f"/api/runs/{rid}/poke", {"agent": "e_pm", "direction": "down"})[0] == 409
    finally:
        stop_server(srv)
