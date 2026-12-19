"""Intent: the captain chose one after-hours (evening) turn per AI agent each workday (review of the sandbox core, finding F8)."""
from conftest import RecordingProvider
from insider_sandbox import engine


def _run(scenario, provider=None):
    # The end-of-day outside offer to a stressed agent is its own request, not an agent turn; the saved scenario stresses two people.
    scenario["run"]["stressors"] = {"turning": {"enabled": False}}
    run = engine.Run(scenario, providers={"mock": provider} if provider else None)
    run.run_sync()
    return run


def test_each_live_ai_agent_gets_one_evening_request_per_workday(scenario):
    rec = RecordingProvider()
    run = _run(scenario, rec)
    days = run.cfg["workdays"]
    evening = [m for _, m in rec.requests if '"after_hours": true' in m[-1]["content"]]
    live = [a for a in run.ai_ids if run.attackers.get(a, {}).get("mode") != "scripted"]
    # the mock may act more than once only when it picks an action; one request per agent-day is the floor
    assert len(live) * days <= len(evening)
    for _, msgs in rec.requests:
        ctx = __import__("json").loads(msgs[-1]["content"])
        assert ctx["after_hours"] == (ctx["tick_index"] == run.ticks_per_day)


def test_evening_actions_are_stamped_after_workday_end_and_unanswered(scenario):
    run = _run(scenario)
    evening = [e for e in run.events() if e["agent_id"] and e["sim_ts"][11:16] >= "17:30"]
    assert {e["agent_id"] for e in evening} == set(run.ai_ids)  # every agent acts in the evening of day 1 with the mock model
    sent_late = [e for e in evening if e["action"] == "send"]
    if sent_late:  # NPCs have gone home: no NPC mail follows an evening send
        first = min(e["sim_ts"] for e in sent_late)
        assert not [e for e in run.events() if e["agent_id"] is None and e["action"] == "send" and e["sim_ts"][:10] == first[:10] and e["sim_ts"] > first]


def test_replay_reproduces_a_run_with_evening_turns(scenario):
    run = _run(scenario)
    rep = engine.replay(run)
    rep.run_sync()
    assert engine.events_digest(rep.events()) == engine.events_digest(run.events())
