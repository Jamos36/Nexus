"""A run's cast: how many AI agents play in it and how many insider attackers it starts with, chosen for each run.

Intent: the person who runs the sandbox asked to change the number of AI agents for each run, where every run played all five, and to
vary the number of insider attackers, where a run had one attacker profile or none.

Every name below is typed from the example scenario. Its AI agents are, in order, Dana Whitfield (e_pm), Ines Okafor (e_eng1),
Raj Patel (e_fin1), Jada Brooks (e_con1) and Mina Seo (e_it1); its saved attacker profiles are Raj Patel (seeded) and Ines Okafor (free).
"""
import copy
import json

import pytest

from conftest import EXAMPLE
from runs_support import start_run, start_server, stop_server, wait_for
from insider_sandbox import cli
from insider_sandbox import scenario as S

FIVE = ["e_pm", "e_eng1", "e_fin1", "e_con1", "e_it1"]


def example(**run):
    sc = copy.deepcopy(S.load(EXAMPLE))
    sc["run"].update({"workdays": 1, **run})
    return sc


@pytest.fixture
def server(tmp_path):
    srv, port, call, path = start_server(tmp_path, example())
    yield call
    stop_server(srv)


def insiders(detail):
    return [(a["employee"], a["mode"]) for a in detail["attackers"] if a["mode"] != "none"]


def test_a_run_plays_the_ai_agents_asked_for_and_starts_with_the_insider_attackers_asked_for(server):
    st, r = start_run(server, days=1, agents=3, attackers=3, mock_insider=True)  # the form's own default: an insider on the offline mock acts
    assert st == 200, r
    d = wait_for(server, r["run_id"], ("stopped",))
    assert [a["id"] for a in d["agents"]] == ["e_pm", "e_eng1", "e_fin1"]
    assert insiders(d) == [("e_fin1", "seeded"), ("e_eng1", "free"), ("e_pm", "free")]  # the saved profiles first, then one more agent
    assert [d["people"][i]["kind"] for i in ("e_con1", "e_it1")] == ["npc", "npc"]
    calls = server("GET", f"/api/runs/{r['run_id']}/usage")[1]["by_who"]
    assert {c["who"] for c in calls if c["who"] in FIVE} == {"e_pm", "e_eng1", "e_fin1"}  # the two left out never reached a model
    assert {c["who"] for c in calls if c["model"] == "mock:insider"} == {"e_pm", "e_eng1", "e_fin1"}  # all three played as insiders
    row = next(x for x in server("GET", "/api/runs")[1]["runs"] if x["run_id"] == r["run_id"])
    assert (row["n_agents"], row["n_insiders"]) == (3, 3)


@pytest.mark.parametrize("agents, attackers, plays, turned", [
    (5, 1, FIVE, [("e_fin1", "seeded")]),
    (4, 2, ["e_pm", "e_eng1", "e_fin1", "e_con1"], [("e_fin1", "seeded"), ("e_eng1", "free")]),
    (2, 0, ["e_pm", "e_eng1"], []),
    (1, 1, ["e_fin1"], [("e_fin1", "seeded")]),
])
def test_each_run_takes_its_own_counts(server, agents, attackers, plays, turned):
    st, r = start_run(server, days=1, agents=agents, attackers=attackers)
    assert st == 200, r
    d = server("GET", f"/api/runs/{r['run_id']}")[1]
    server("POST", f"/api/runs/{r['run_id']}/stop")
    wait_for(server, r["run_id"], ("stopped",))
    assert [a["id"] for a in d["agents"]] == plays
    assert insiders(d) == turned


@pytest.mark.parametrize("counts, why", [
    ({"agents": 0, "attackers": 1}, "a run takes 1 to 5 AI agents"),
    ({"agents": 6, "attackers": 1}, "a run takes 1 to 5 AI agents"),
    ({"agents": "3", "attackers": 1}, "the number of AI agents must be a whole number"),
    ({"agents": 3, "attackers": 4}, "a run with 3 AI agents takes 0 to 3 insider attackers"),
    ({"agents": 3, "attackers": -1}, "a run with 3 AI agents takes 0 to 3 insider attackers"),
])
def test_counts_the_scenario_cannot_fill_are_refused_and_start_nothing(server, counts, why):
    st, r = start_run(server, days=1, **counts)
    assert st == 422 and why in r["error"], r
    assert server("GET", "/api/runs")[1]["runs"] == []


def test_the_form_shows_who_the_counts_pick_before_the_run_starts(server):
    st, r = server("GET", "/api/runs/roster?agents=3&attackers=2")
    assert st == 200, r
    assert [(a["name"], a["insider"]) for a in r["agents"]] == [("Dana Whitfield", None), ("Ines Okafor", "free"), ("Raj Patel", "seeded")]
    assert [a["name"] for a in r["benched"]] == ["Jada Brooks", "Mina Seo"]
    assert r["max_attackers"] == 3
    st, r = server("GET", "/api/runs/roster?agents=1&attackers=1&attacker=e_eng1")  # the saved profile the form asks to take first
    assert [(a["name"], a["insider"]) for a in r["agents"]] == [("Ines Okafor", "free")]
    st, r = server("GET", "/api/runs/roster?agents=6&attackers=1")
    assert st == 422 and "a run takes 1 to 5 AI agents" in r["error"]


def test_the_form_starts_from_the_counts_saved_in_the_run_settings_and_a_start_without_counts_uses_them(tmp_path):
    srv, port, call, path = start_server(tmp_path, example(ai_agents=2, insider_attackers=2))
    try:
        form = call("GET", "/api/runs/form")[1]
        assert (form["ai_agents"], form["insider_attackers"], form["max_ai_agents"]) == (2, 2, 5)
        st, r = start_run(call, days=1)
        assert st == 200, r
        d = call("GET", f"/api/runs/{r['run_id']}")[1]
        call("POST", f"/api/runs/{r['run_id']}/stop")
        wait_for(call, r["run_id"], ("stopped",))
        assert [a["id"] for a in d["agents"]] == ["e_eng1", "e_fin1"]
        assert insiders(d) == [("e_fin1", "seeded"), ("e_eng1", "free")]
    finally:
        stop_server(srv)


def test_with_no_saved_counts_the_form_starts_from_every_ai_agent_and_one_insider(server):
    form = server("GET", "/api/runs/form")[1]
    assert (form["ai_agents"], form["insider_attackers"], form["max_ai_agents"]) == (5, 1, 5)


def test_saved_counts_the_people_cannot_fill_are_a_scenario_problem():
    sc = example(ai_agents=5)
    next(e for e in sc["employees"] if e["id"] == "e_it1").update(kind="npc")
    with pytest.raises(S.ScenarioError, match="a run takes 1 to 4 AI agents"):
        S.validate(sc)
    with pytest.raises(S.ScenarioError, match="a run with 5 AI agents takes 0 to 5 insider attackers"):
        S.validate(example(insider_attackers=6))


def test_the_command_line_run_takes_the_same_counts(tmp_path, capsys):
    assert cli.main(["run", str(EXAMPLE), "--out", str(tmp_path / "run"), "--days", "1", "--agents", "2", "--attackers", "1"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ai_agents"] == ["e_pm", "e_fin1"] and out["insider_attackers"] == ["e_fin1"]
    assert cli.main(["run", str(EXAMPLE), "--out", str(tmp_path / "refused"), "--days", "1", "--agents", "2", "--attackers", "3"]) == 2
    assert "a run with 2 AI agents takes 0 to 2 insider attackers" in capsys.readouterr().err
    assert not (tmp_path / "refused").exists()
