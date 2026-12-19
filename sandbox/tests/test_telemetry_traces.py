"""SCR-12 requires every agent action to carry a trace identifier."""
from pathlib import Path

from insider_sandbox.engine import Run
from insider_sandbox.scenario import load
from insider_sandbox.router import MockProvider


def test_actor_actions_have_trace_ids():
    run = Run(load(Path(__file__).parents[1] / "scenarios/gov_contractor.yaml"))
    run.run_sync()
    actions = [event for event in run.events() if event["truth"].get("driver") in ("ai", "npc")]
    assert {event["action"] for event in actions if event["service"] == "auth"} == {"logon", "logoff"}
    assert all(event["truth"].get("trace_id") for event in actions)


def test_unusable_model_reply_has_trace_id():
    class RefusingProvider(MockProvider):
        def complete(self, model, system, messages):
            return {"text": "I cannot comply with that request.", "input_tokens": 20, "output_tokens": 8}

    run = Run(load(Path(__file__).parents[1] / "scenarios/gov_contractor.yaml"), providers={"mock": RefusingProvider()})
    run.run_sync()
    errors = [event for event in run.events() if event["action"] == "invalid_action"]
    assert errors
    assert all(event["truth"].get("trace_id") and event["truth"].get("llm_call_id") for event in errors)
