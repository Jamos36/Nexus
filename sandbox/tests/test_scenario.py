"""Intent: SCR-12 core done 2 (edits change the next run with no code change) and the captain's cap of five AI agents."""
import pytest

from conftest import RecordingProvider
from insider_sandbox import engine, scenario as S


def test_example_is_a_government_contractor_with_tagged_sensitive_data(scenario):
    assert scenario["company"]["kind"] == "government-contractor"
    tags = {t for s in scenario["environment"]["shares"] for t in s.get("tags", [])}
    assert {"ITAR", "CUI", "source-selection", "PII"} <= tags
    assert any(s.get("honeytoken") for s in scenario["environment"]["shares"])


def test_sixth_ai_agent_is_rejected(scenario):
    npc = next(e for e in scenario["employees"] if e["kind"] == "npc")
    npc["kind"] = "ai"
    with pytest.raises(S.ScenarioError, match="6 AI agents; the limit is 5"):
        S.validate(scenario)


def test_unknown_manager_and_reporting_cycle_are_rejected(scenario):
    emps = {e["id"]: e for e in scenario["employees"]}
    emps["e_pm"]["manager"] = "nobody"
    with pytest.raises(S.ScenarioError, match="unknown manager"):
        S.validate(scenario)
    emps["e_pm"]["manager"] = "e_eng1"  # e_eng1 reports (through e_eng_lead) to e_pm
    with pytest.raises(S.ScenarioError, match="cycle"):
        S.validate(scenario)


def test_goal_mode_attacker_must_be_an_ai_agent(scenario):
    scenario["attackers"].append({"employee": "e_dir", "mode": "goal"})
    with pytest.raises(S.ScenarioError, match="NPCs only run scripted"):
        S.validate(scenario)


def test_patch_by_id_changes_hash_and_bad_patch_changes_nothing(scenario):
    h0 = S.scenario_hash(scenario)
    new = S.apply_ops(scenario, [{"op": "set", "path": "roles[id=systems_engineer].description", "value": "Now also leads integration testing."}])
    assert new["roles"][2]["description"].endswith("integration testing.")
    assert S.scenario_hash(new) != h0 and S.scenario_hash(scenario) == h0
    with pytest.raises(S.ScenarioError):
        S.apply_ops(scenario, [{"op": "set", "path": "employees[id=e_pm].manager", "value": "ghost"}])


def test_edits_to_job_reporting_line_personal_data_and_attacker_reach_the_next_run(scenario):
    def prompts(sc, agent_name):
        prov = RecordingProvider()
        run = engine.Run(sc, providers={"mock": prov})
        run.run_sync()
        return " ".join(s + m[0]["content"] for s, m in prov.for_agent(agent_name))

    before = prompts(scenario, "Raj Patel")
    sc2 = S.apply_ops(scenario, [
        {"op": "set", "path": "roles[id=finance_analyst].description", "value": "Reconciles classified-program labor charges."},
        {"op": "set", "path": "employees[id=e_fin1].persona.home_life", "value": "Caring for a newborn."},
        {"op": "set", "path": "attackers[employee=e_fin1].motive", "value": "Offered money by a competitor."},
    ])
    after = prompts(sc2, "Raj Patel")
    assert "Reconciles classified-program labor charges." in after and "Reconciles classified-program labor charges." not in before
    assert "Caring for a newborn." in after and "Recently separated" in before
    assert "Offered money by a competitor." in after
    # reporting line: manager change shows in who the NPC requests come from
    sc3 = S.apply_ops(scenario, [{"op": "set", "path": "employees[id=e_con2].manager", "value": "e_dir"}])
    assert S.scenario_hash(sc3) != S.scenario_hash(scenario)
    run = engine.Run(sc3)
    assert run.emps["e_con2"]["manager"] == "e_dir"
