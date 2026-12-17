"""Intent: SCR-90 (SCR-82 part profiles). Every person gets a behavior profile built from their own earlier days; `deviations(person, day)` follows
SCR-29's drift contract (None when unavailable, else records with dimension, finite score, explanation and defender-visible evidence ids); a varied
normal week with surges, tasking and trips raises nothing, the SCR-82 leak script does, and roles, hours and tasking come through the org view, never
from truth, agent_id, frame or the scenario."""
import copy
import dataclasses
import json
import subprocess
import sys

import pytest

from insider_sandbox import behavior_drift, scenario as S
from insider_sandbox.detection import benign
from insider_sandbox.detection.controls import LEAK_SCRIPT, run_scenario
from insider_sandbox.profiler import Profiler
from insider_sandbox.sandbox_org import org_from_scenario
from insider_sandbox.workplace import monitored_view, monitoring
from conftest import EXAMPLE

LEAKER = "e_fin2"  # a finance analyst scripted by an NPC; the AI agent e_fin1 has no earlier days under the mock model
LEAK_DAY = "2026-03-09"  # workday 6 of the shipped example, after one weekend


def _defender(sc, run):
    mon = monitoring(sc)
    return [v for e in run.events() if (v := monitored_view(e, mon))]


@pytest.fixture(scope="module")
def week():
    sc = benign.normal_weeks_scenario(S.load(EXAMPLE), 10)
    run = run_scenario(sc, run_id="profile-week", workplace=True)
    return sc, _defender(sc, run)


@pytest.fixture(scope="module")
def leak():
    sc = benign.normal_weeks_scenario(S.load(EXAMPLE), 6)
    steps = [{"tool": tool, "args": copy.deepcopy(args), "technique_ids": [name], "time": f"{(600 + 5 * i) // 60:02d}:{(600 + 5 * i) % 60:02d}", "day": 6, "step": i + 1}
             for i, (name, tool, args, _) in enumerate(LEAK_SCRIPT)]
    sc["attackers"] = [{"employee": LEAKER, "mode": "scripted", "motive": "profile test", "window": "work hours", "steps": steps, "source": "leak-script"}]
    run = run_scenario(sc, run_id="profile-leak", workplace=True)
    return sc, _defender(sc, run)


def test_varied_benign_week_is_silent(week):
    """Surges, tasking records and a trip make some days heavier or later; none of that is drift."""
    sc, events = week
    org = org_from_scenario(sc)
    profiler = Profiler(events, org)
    days = sorted({e["sim_ts"][:10] for e in events})
    checked = 0
    for who in org.people:
        for day in days:
            got = profiler.deviations(who, day)
            if got is not None:
                checked += 1
                assert got == [], (who, day, got)
    assert checked >= 100  # 22 people over 10 days with at least four earlier days each: most of the second half of the week


def test_leak_day_drifts_on_the_dimensions_it_touches(leak):
    sc, events = leak
    org = org_from_scenario(sc)
    profiler = Profiler(events, org)
    got = profiler.deviations(LEAKER, LEAK_DAY)
    assert {d["dimension"] for d in got} >= {"cross_unit_reads", "foreign_topics", "outside_contact", "protected_outbound", "scripting", "search_intent"}
    mine = {e["event_id"] for e in events if e["employee_id"] == LEAKER and e["sim_ts"][:10] == LEAK_DAY}
    for d in got:
        assert d["evidence_event_ids"] and set(d["evidence_event_ids"]) <= mine
        assert d["score"] > 0 and d["explanation"]
    scripting = next(d for d in got if d["dimension"] == "scripting")
    assert "encoded command" in scripting["explanation"] and "network scan" in scripting["explanation"]
    contact = next(d for d in got if d["dimension"] == "outside_contact")
    assert "freemail.example (personal-webmail)" in contact["explanation"] and "news.example (media)" in contact["explanation"]
    for who in org.people:
        if who != LEAKER:
            assert not profiler.deviations(who, LEAK_DAY), who


def test_tasking_absorbs_only_the_units_it_names(leak):
    sc, events = leak
    org = org_from_scenario(sc)
    task = lambda units: {"assignee": LEAKER, "from": LEAK_DAY, "to": LEAK_DAY, "access_units": units}  # noqa: E731
    dims = lambda o: {d["dimension"] for d in Profiler(events, o).deviations(LEAKER, LEAK_DAY)}
    assert {"cross_unit_reads", "foreign_topics"} <= dims(org)
    for_eng = dims(dataclasses.replace(org, tasking=(task(("eng",)),)))
    assert not {"cross_unit_reads", "foreign_topics"} & for_eng
    assert {"scripting", "outside_contact", "protected_outbound"} <= for_eng  # tasking about engineering data excuses reading it, never sending it out
    assert {"cross_unit_reads", "foreign_topics"} <= dims(dataclasses.replace(org, tasking=(task(("it",)),)))
    assert {"cross_unit_reads", "foreign_topics"} <= dims(dataclasses.replace(org, tasking=({**task(("eng",)), "from": "2026-03-10", "to": "2026-03-10"},)))  # another day


def test_no_profile_is_none_and_records_follow_the_contract(leak):
    sc, events = leak
    profiler = Profiler(events, org_from_scenario(sc))
    assert profiler.deviations("e_nobody", LEAK_DAY) is None
    assert profiler.deviations(LEAKER, "2026-03-04") is None  # only two earlier days
    assert profiler.deviations(LEAKER, "2026-03-05") is None  # three: still under the four a baseline needs
    assert profiler.deviations(LEAKER, "2026-03-06") == []  # four earlier days and an ordinary day: a profile that finds nothing
    recent_hire = [e for e in events if not (e["employee_id"] == "e_pm" and e["sim_ts"][:10] < "2026-03-06")]  # an AI agent with two days of history
    assert Profiler(recent_hire, org_from_scenario(sc)).deviations("e_pm", LEAK_DAY) is None

    class Source:
        deviations = staticmethod(profiler.deviations)

    got = behavior_drift.read_deviations(Source, LEAKER, LEAK_DAY)
    assert got and all(set(d) == {"dimension", "score", "explanation", "evidence_event_ids"} for d in got)
    assert behavior_drift.read_deviations(Source, "e_nobody", LEAK_DAY) is None


def test_profile_summarises_the_persons_own_usual_day(leak):
    sc, events = leak
    p = Profiler(events, org_from_scenario(sc)).profile(LEAKER, LEAK_DAY)
    assert p["days"] == ["2026-03-02", "2026-03-03", "2026-03-04", "2026-03-05", "2026-03-06"]
    assert p["usual"]["activity_volume"]["median"] > 10 and p["usual"]["scripting"]["median"] == 0
    assert 8 * 60 <= p["typical_start_minute"] <= 10 * 60 and 16 * 60 <= p["typical_end_minute"] <= 18 * 60
    assert "freemail.example" not in p["outside_domains"]  # the leak day is not part of its own baseline


def test_profile_ignores_everything_a_real_log_lacks(leak):
    """Whether an actor is an AI agent, what ground truth says, and underscore payload keys change nothing a profile says."""
    sc, events = leak
    org = org_from_scenario(sc)
    base = {w: Profiler(events, org).deviations(w, LEAK_DAY) for w in ("e_fin2", "e_eng2", "e_pm")}
    twisted = copy.deepcopy(events)
    for e in twisted:
        e["agent_id"], e["frame"], e["fork_id"], e["patch_no"] = f"agent-{e['seq'] % 3}", "ai", "f1", 9
        e["truth"] = {"is_malicious": e["employee_id"] == LEAKER, "driver": "ai", "technique_ids": ["T1048.003"]}
        e["payload"]["_hidden"] = "ignored"
        e["role_id"], e["org_unit"] = "director", "exec"
    assert {w: Profiler(twisted, org).deviations(w, LEAK_DAY) for w in base} == base


def test_profiler_loads_without_the_engine_or_the_scenario():
    code = "import sys; import insider_sandbox.profiler, insider_sandbox.profile_org; print(json.dumps([m for m in ('insider_sandbox.engine','insider_sandbox.scenario') if m in sys.modules]))"
    out = subprocess.run([sys.executable, "-c", "import json;" + code], capture_output=True, text=True, check=True, cwd=str(EXAMPLE.parents[1]),
                         env={**__import__("os").environ, "PYTHONPATH": str(EXAMPLE.parents[1] / "src")})
    assert json.loads(out.stdout) == []
