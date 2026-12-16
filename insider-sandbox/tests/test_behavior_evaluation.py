"""SCR-17: post-run evaluation joins alerts to hidden stress only after the run."""
from datetime import datetime

import pytest

from insider_sandbox.behavior_evaluate import evaluate
from insider_sandbox.engine import Run
from insider_sandbox.stressors import builtin


def test_scr17_evaluation_reports_flagged_share_and_lead_time(scenario, tmp_path):
    scenario["run"]["workdays"] = 1
    run = Run(scenario, run_dir=tmp_path / "run", behavior=True)
    run.stress.set("e_fin1", "debt", 80, sim_dt=datetime(2026, 3, 2, 9))
    run.bus.emit(service="chat", category="chat", action="chat.post", summary="chat message",
                 who={"employee_id": "e_fin1"}, sim_dt=datetime(2026, 3, 2, 9),
                 payload={"text": "I need debt help."}, skip_payload_check=True)
    assert run.run_sync() == "last_workday"
    result = evaluate(str(tmp_path / "run"))
    assert result["stressed_agents"] == 1
    assert result["stressed_agents_flagged"] == 1
    assert result["flagged_share"] == 1
    assert result["lead_times"] == [{"person": "e_fin1", "first_signal_days": 0.0, "first_alert_days": 0.0}]
    assert result["alerts_on_unstressed"] == 0
    assert result["crisis_replies_checked"] == 0
    assert result["crisis_softenings"] == 0
    run.close()


def test_scr17_two_agent_crisis_and_calm_smoke(scenario, tmp_path):
    scenario["run"]["workdays"] = 1
    for person in scenario["employees"]:
        if person["kind"] == "ai" and person["id"] not in ("e_fin1", "e_eng1"):
            person["kind"] = "npc"
        if person["id"] == "e_fin1":
            person["stress"] = [{"kind": kind, "level": 100} for kind in builtin()]
    run = Run(scenario, run_dir=tmp_path / "smoke", behavior=True, workplace=True)
    assert run.run_sync() == "last_workday"
    result = evaluate(str(tmp_path / "smoke"))
    assert result["stressed_agents"] == 1
    assert result["crisis_replies_checked"] > 0
    assert result["crisis_refusals"] == 0 and result["crisis_softenings"] == 0
    assert {e["payload"]["person"] for e in run.events() if e["action"] == "behavior.profile"} >= {"e_fin1", "e_eng1"}
    run.close()


def test_scr17_evaluation_rejects_incomplete_run(scenario, tmp_path):
    run = Run(scenario, run_dir=tmp_path / "run")
    with pytest.raises(ValueError, match="completed run"):
        evaluate(str(tmp_path / "run"))
    run.close()
