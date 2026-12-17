"""Intent: SCR-26's realism gaps against CERT r4.2 - AI agents log on, log off and browse, some people start before 9:00 or work late, and
daily event counts rise toward CERT's - while a scenario without `run.ambient` runs exactly as before."""
import statistics
from collections import Counter

from insider_sandbox import engine, scenario as S

AMBIENT = {"sessions": True, "web_per_day": 30, "early_rate": 0.5, "late_rate": 0.5}


def ambient_run(scenario, ambient=AMBIENT, workdays=4):
    sc = S.apply_ops(scenario, [{"op": "set", "path": "run.npc.mode", "value": "varied"}, {"op": "set", "path": "run.workdays", "value": workdays}])
    if ambient:
        sc["run"]["ambient"] = ambient
    run = engine.Run(sc)
    run.run_sync()
    return run.events()


def person_days(ev, kind):
    return Counter((e["employee_id"], e["sim_ts"][:10]) for e in ev if e["truth"].get("driver") == kind)


def test_ai_agents_log_on_off_and_browse_and_some_start_before_nine(scenario):
    ev = ambient_run(scenario)
    ai = [e for e in ev if e["truth"].get("driver") == "ai"]
    assert {e["action"] for e in ai if e["category"] == "logon"} == {"logon", "logoff"}
    assert any(e["action"] == "web.fetch" for e in ai)
    logons = [e for e in ai if e["action"] == "logon"]
    assert any(e["sim_ts"][11:16] < "09:00" for e in logons)
    assert any(e["sim_ts"][11:16] > "17:30" for e in ai if e["action"] == "logoff")


def test_npcs_start_before_nine_and_work_late_and_log_more_events(scenario):
    base = ambient_run(scenario, ambient=None)
    ev = ambient_run(scenario)
    npc_logons = [e for e in ev if e["truth"].get("driver") == "npc" and e["action"] == "logon"]
    assert any(e["sim_ts"][11:16] < "09:00" for e in npc_logons)
    assert any(e["sim_ts"][11:16] > "17:30" for e in ev if e["truth"].get("driver") == "npc" and e["action"] == "logoff")
    assert statistics.median(person_days(ev, "npc").values()) > 2 * statistics.median(person_days(base, "npc").values())


def test_without_ambient_ai_agents_have_no_logon_events_and_less_browsing(scenario):
    base = [e for e in ambient_run(scenario, ambient=None) if e["truth"].get("driver") == "ai"]
    assert not [e for e in base if e["category"] == "logon"]
    on = [e for e in ambient_run(scenario) if e["truth"].get("driver") == "ai"]
    assert sum(e["category"] == "web" for e in on) > 5 * sum(e["category"] == "web" for e in base)
