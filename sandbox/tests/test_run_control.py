"""Intent: SCR-12 core done 7 (pause, numbered patch, resume, stop on command; self-stop at spend cap, real-time limit, last workday)
and done 8 (replaying a run with its patches and its response cache reproduces its events)."""
import time

import pytest

from insider_sandbox import engine
from insider_sandbox.router import CacheMiss, MockProvider, Provider


def test_pause_edit_resume_then_stop_on_command(scenario):
    run = engine.Run(scenario)
    run.bus.subscribe(lambda e: run.pause() if e["action"] == "day_end" else None)
    run.pause()
    run.start()
    assert run.wait_paused() and run.status == "paused"
    # Control acts at the boundary, before tick 1: run_start is the newest event. Before it come only the start-of-run
    # stressor events for the scenario's own stressors (the example scenario is user-editable and may have none or many).
    started = run.events()
    assert started[-1]["action"] == "run_start" and run.bus.last_seq == started[-1]["seq"]
    assert all(e["action"].startswith("stressor.") for e in started[:-1])
    patch = run.edit([{"op": "set", "path": "roles[id=finance_analyst].description", "value": "Edited while paused."}])
    assert patch["patch_no"] == 1 and patch["sim_ts"] == "2026-03-02T09:00:00.000Z"
    with pytest.raises(Exception):
        run.edit([{"op": "set", "path": "employees[id=e_pm].manager", "value": "ghost"}])
    assert run.bus.patch_no == 1  # the bad edit used no number
    run.resume()
    deadline = time.time() + 60
    while not (run.status == "paused" and run.next_slot == (2, 0)) and time.time() < deadline:
        time.sleep(0.01)
    assert run.next_slot == (2, 0)
    run.stop()
    run.join(30)
    assert run.status == "stopped" and run.stop_reason == "user_stop"
    ev = run.events()
    assert ev[-1]["action"] == "run_end" and ev[-1]["payload"]["reason"] == "user_stop"
    assert {e["patch_no"] for e in ev if e["action"] == "day_start"} == {1}  # patch shows on every later event
    assert [e["payload"]["patch_no"] for e in ev if e["action"] == "patch"] == [1]


def test_edit_is_refused_while_running(scenario):
    class Slow(Provider):
        def complete(self, model, system, messages):
            time.sleep(0.02)
            return MockProvider().complete(model, system, messages)

    run = engine.Run(scenario, providers={"mock": Slow()})
    run.start()
    while run.status != "running":
        time.sleep(0.005)
    with pytest.raises(RuntimeError, match="paused"):
        run.edit([{"op": "set", "path": "name", "value": "x"}])
    run.stop()
    run.join(30)
    assert run.stop_reason == "user_stop"


def test_stops_itself_at_last_workday_spend_cap_and_real_time_limit(scenario):
    scenario["run"]["workdays"] = 2  # the example scenario is user-editable; pin the length this test counts on
    last = engine.Run(scenario)
    assert last.run_sync() == "last_workday" and last.events()[-1]["payload"] == {"reason": "last_workday", "day": 2, "tick": last.ticks_per_day}
    # The cap is in dollars, so only a paid model counts toward it: the key tier goes on a priced Claude model, answered offline by the mock.
    paid = {**scenario, "run": {**scenario["run"], "spend_cap_usd": 0.01, "models": {"tiers": {**scenario["run"]["models"]["tiers"], "key": "anthropic:claude-sonnet-5-5"},
                                                                                       "pricing_usd_per_mtok": {"anthropic:claude-sonnet-5-5": {"input": 2, "output": 10}}}}}
    capped = engine.Run(paid, providers={"anthropic": MockProvider()})
    assert capped.run_sync() == "spend_cap" and capped.router.spent >= 0.01
    scenario["run"]["real_time_limit_s"] = 5
    clock = iter(range(0, 10000, 2))  # fake monotonic clock: 2 s per reading
    limited = engine.Run(scenario, time_fn=lambda: next(clock))
    assert limited.run_sync() == "real_time_limit" and limited.events()[-1]["payload"]["reason"] == "real_time_limit"


def test_replay_with_patches_and_cache_reproduces_events_without_calling_a_model(scenario):
    run = engine.Run(scenario)
    run.pause()
    run.start()
    run.wait_paused()
    run.edit([{"op": "set", "path": "employees[id=e_fin1].persona.home_life", "value": "Moved in with family; stress eased."}])
    run.resume()
    run.join(120)
    assert run.stop_reason == "last_workday"
    rep = engine.replay(run)
    assert rep.run_sync() == "last_workday"
    assert engine.events_digest(rep.events()) == engine.events_digest(run.events())
    assert rep.router.calls == rep.router.hits > 0  # every reply came from the cache
    assert [e["patch_no"] for e in rep.events()] == [e["patch_no"] for e in run.events()] and max(e["patch_no"] for e in rep.events()) == 1


def test_replay_fails_loudly_when_the_cache_lacks_an_entry(scenario):
    run = engine.Run(scenario)
    run.run_sync()
    rep = engine.replay(run)
    rep.store.db.execute("delete from llm_cache")
    with pytest.raises(CacheMiss):
        rep.run_sync()
    assert rep.stop_reason == "cache_miss"


def test_replay_applies_a_patch_made_at_a_later_day(scenario):
    run = engine.Run(scenario)
    run.bus.subscribe(lambda e: run.pause() if e["action"] == "day_end" and e["payload"]["day"] == 1 else None)
    run.start()
    run.wait_paused()
    run.edit([{"op": "add", "path": "environment.shares", "value": {"id": "s_new", "path": "/prog/new-bid.txt", "sensitivity": "restricted", "tags": ["source-selection"], "owner_unit": "prog"}}])
    run.resume()
    run.join(120)
    assert run.patches()[0]["sim_ts"] == "2026-03-03T09:00:00.000Z"
    rep = engine.replay(run)
    rep.run_sync()
    assert engine.events_digest(rep.events()) == engine.events_digest(run.events())
    assert "/prog/new-bid.txt" in rep.world.files.meta
