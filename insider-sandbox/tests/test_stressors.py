"""Intent: SCR-17's approved stressor catalog, load examples and dated life events."""
from conftest import RecordingProvider
from insider_sandbox import engine, stressors
from insider_sandbox.envelope import defender_view
from insider_sandbox.router import Provider


def test_approved_stressor_load_examples():
    cat = stressors.builtin()
    assert len(cat) == 12
    assert stressors.compute_load({"debt": 80}, 50, cat) == 30
    assert stressors.compute_load({"bankruptcy": 100, "marital": 70}, 50, cat) == 73
    four = {"bankruptcy": 100, "marital": 100, "bereavement": 100, "depression": 100}
    assert stressors.compute_load(four, 50, cat) == 97
    assert stressors.compute_load({k: 100 for k in cat}, 50, cat) == 100
    assert stressors.compute_load(four, 90, cat) == 58


def test_stressor_start_and_large_drop_are_dated_and_hidden(scenario):
    run = engine.Run(scenario)
    at = run.slot_dt(1, 0)
    run.stress.set("e_fin1", "debt", 80, sim_dt=at)
    run.stress.set("e_fin1", "debt", 0, sim_dt=at)
    events = [e for e in run.events() if e["action"] == "stressor.life_event"]
    assert len(events) == 2
    assert all(e["sim_ts"].startswith("2026-03-02T09:00:00") for e in events)
    assert all(defender_view(e) is None for e in events)
    assert len(run._life_events["e_fin1"]) == 2


def test_paused_edit_reaches_agent_prompt_and_hidden_truth(scenario):
    scenario["run"]["workdays"] = 1
    employee = next(e for e in scenario["employees"] if e["id"] == "e_fin1")
    employee["stress"] = [{"kind": "debt", "level": 40}]
    provider = RecordingProvider()
    run = engine.Run(scenario, providers={"mock": provider})
    run.pause()
    run.start()
    try:
        assert run.wait_paused()
        run.edit([{"op": "set", "path": "employees[id=e_fin1].stress", "value": [{"kind": "debt", "level": 100}, {"kind": "bankruptcy", "level": 100}]}])
        run.resume()
        run.join(60)
        assert run.stop_reason == "last_workday"
    finally:
        if run.status != "stopped":
            run.stop()
            run.join(30)
    prompts = provider.for_agent(run.emps["e_fin1"]["name"])
    assert prompts and "Private life" in prompts[0][0] and "Debt" in prompts[0][0]
    changes = [e for e in run.events() if e["action"] == "stressor.changed" and e["payload"]["source"] == "paused_edit"]
    assert len(changes) == 2 and all(defender_view(e) is None for e in changes)
    assert any("got much worse" in line for line in run._life_events["e_fin1"])
    assert len(run.stress.truth.read("stressor.changed", "e_fin1")) == 3


def test_emergent_turn_only_offers_eligible_unassigned_agent(scenario):
    class AcceptOffer(Provider):
        def complete(self, model, system, messages):
            return {"text": '{"decision":"accept","reason":"financial pressure"}', "input_tokens": 10, "output_tokens": 10}

    scenario["run"]["stressors"] = {"turning": {"opportunity_rate": 1}}
    scenario["attackers"] = [a for a in scenario["attackers"] if a["employee"] != "e_fin1"]
    employee = next(e for e in scenario["employees"] if e["id"] == "e_fin1")
    employee["persona"]["resilience"] = 50
    employee["stress"] = [{"kind": "debt", "level": 100}, {"kind": "bankruptcy", "level": 100}]
    no_attacker = next(e for e in scenario["employees"] if e["id"] == "e_eng1")
    no_attacker["persona"]["resilience"] = 50
    no_attacker["stress"] = [{"kind": "debt", "level": 100}, {"kind": "bankruptcy", "level": 100}]
    run = engine.Run(scenario, providers={"mock": AcceptOffer()})
    run._turning_check(1)
    assert run.attackers["e_fin1"]["mode"] == "goal"
    assert run.attackers["e_fin1"]["source"] == "emergent"
    assert run.attackers["e_eng1"]["mode"] == "goal"
    events = [e for e in run.events() if e["action"] == "stressor.turning"]
    assert {e["employee_id"] for e in events} == {"e_fin1", "e_eng1"}
    assert all(e["payload"]["decision"] == "accept" and defender_view(e) is None for e in events)
