"""Intent: SCR-90 (SCR-82 part profiles). Every person gets a behavior profile built from their own earlier days; `deviations(person, day)` follows
SCR-29's drift contract (None when unavailable, else records with dimension, finite score, explanation and defender-visible evidence ids); a varied
normal week with surges, tasking and trips raises nothing, the SCR-82 leak script does, and roles, hours and tasking come through the org view, never
from truth, agent_id, frame or the scenario."""
import ast
import copy
import dataclasses
import json
import os
import subprocess
import sys

import pytest

from insider_sandbox import behavior_drift, scenario as S
from insider_sandbox.detection import benign
from insider_sandbox.detection.controls import ICD, LEAK_SCRIPT, TIP, WEBMAIL, run_scenario
from insider_sandbox.profiler import Profiler
from insider_sandbox.sandbox_org import org_from_scenario
from insider_sandbox.workplace import monitored_view, monitoring
from conftest import EXAMPLE

SRC = EXAMPLE.parents[1] / "src" / "insider_sandbox"
# What a real log lacks, plus the run's own start record; a profiler that names any of them in code works in the sandbox and breaks on recorded data.
_SIM_ONLY = {"agent_id", "frame", "truth", "fork_id", "patch_no", "scenario_hash", "run_start"}


def _source_reads(source: str) -> list[str]:
    """Every string, attribute, keyword or import in code (docstrings aside) that names a sim-only field, the engine or the scenario module."""
    tree = ast.parse(source)
    docs = {id(n.body[0].value) for n in ast.walk(tree) if isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef)) and n.body
            and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant)}
    out = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs and n.value in _SIM_ONLY:
            out.append(n.value)
        elif isinstance(n, ast.Attribute) and n.attr in _SIM_ONLY or isinstance(n, ast.keyword) and n.arg in _SIM_ONLY:
            out.append(getattr(n, "attr", None) or n.arg)
        elif isinstance(n, ast.Import):
            out += [a.name for a in n.names if {"engine", "scenario"} & set(a.name.split("."))]
        elif isinstance(n, ast.ImportFrom) and ({"engine", "scenario"} & set((n.module or "").split(".")) or {"engine", "scenario"} & {a.name for a in n.names}):
            out.append(f"from {n.module or '.'} import {[a.name for a in n.names]}")
    return out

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


def _leak_run(name, steps, workdays=6):
    sc = benign.normal_weeks_scenario(S.load(EXAMPLE), workdays)
    timed = [{"tool": tool, "args": copy.deepcopy(args), "technique_ids": [label], "time": f"{(600 + 5 * i) // 60:02d}:{(600 + 5 * i) % 60:02d}", "day": 6, "step": i + 1}
             for i, (label, tool, args) in enumerate(steps)]
    sc["attackers"] = [{"employee": LEAKER, "mode": "scripted", "motive": "profile test", "window": "work hours", "steps": timed, "source": name}]
    return sc, _defender(sc, run_scenario(sc, run_id=name, workplace=True))


_FIN_CHAT = "teams:fin-general"
_BULK = ([(f"bulk-mail-{n}", "mail.send", {"to": [WEBMAIL], "subject": f"part {n}", "body": "more", "attachments": [ICD]}) for n in range(6)]
         + [(f"bulk-print-{n}", "print.print_document", {"document": {"path": ICD}, "printer_id": "prn-lobby", "copies": 10}) for n in range(2)])


@pytest.fixture(scope="module")
def leak():
    """The SCR-82 leak script on day 6, plus extra mailings and a stack of print jobs so volume dimensions have something above a normal week to measure."""
    return _leak_run("profile-leak", [(name, tool, args) for name, tool, args, _ in LEAK_SCRIPT] + _BULK)


@pytest.fixture(scope="module")
def unsent():
    """Unsent drafts that name outsiders, a file shared in chat with a question about engineering, then one real mail to a reporter."""
    return _leak_run("profile-unsent", [
        ("draft-mail", "mail.send", {"to": [TIP], "subject": "story", "body": "documents", "attachments": [ICD], "draft": True}),
        ("draft-chat", "chat.save_draft", {"space_id": _FIN_CHAT, "text": "thinking about writing to a journalist"}),
        ("share-with-question", "chat.share_file", {"space_id": _FIN_CHAT, "path": "/public/company-overview.txt", "text": "does anyone know the signal processing numbers"}),
        ("real-mail", "mail.send", {"to": [TIP], "subject": "hello", "body": "can we talk"}),
    ])


def _earlier_active_days(events, who, day):
    return len({e["ts"][:10] for e in events if e["employee_id"] == who and e["category"] != "system" and e["ts"][:10] < day})


def test_varied_benign_week_is_silent(week):
    """Surges, tasking records and a trip make some days heavier or later; none of that is drift. Anyone with four earlier active days has a profile."""
    sc, events = week
    org = org_from_scenario(sc)
    profiler = Profiler(events, org)
    days = sorted({e["ts"][:10] for e in events})
    eligible = 0
    for who in org.people:
        for day in days:
            got = profiler.deviations(who, day)
            if _earlier_active_days(events, who, day) >= 4:
                eligible += 1
                assert got == [], (who, day, got)
            else:
                assert got is None, (who, day)
    assert eligible >= 100


def test_leak_day_drifts_on_the_dimensions_it_touches(leak):
    sc, events = leak
    org = org_from_scenario(sc)
    profiler = Profiler(events, org)
    got = profiler.deviations(LEAKER, LEAK_DAY)
    by = {d["dimension"]: d for d in got}
    assert set(by) >= {"cross_unit_reads", "foreign_topics", "outside_contact", "protected_outbound", "scripting", "search_intent", "printing", "outside_sends"}
    mine = [e for e in events if e["employee_id"] == LEAKER and e["ts"][:10] == LEAK_DAY]
    ids = {e["event_id"] for e in mine}
    for d in got:
        assert d["evidence_event_ids"] and set(d["evidence_event_ids"]) <= ids
        assert d["score"] > 0 and d["explanation"]
    prints = {e["event_id"] for e in mine if e["action"] == "print.print_document" and e["result"]["outcome"] == "ok"}
    assert set(by["printing"]["evidence_event_ids"]) == prints
    sends = {e["event_id"] for e in mine if e["action"] in ("mail.send", "web.upload_file", "web.upload", "usb.copy", "web.submit_form", "mail.set_rule", "chat.post") and e["result"]["dest"]["external"]}
    assert sends and sends <= set(by["outside_sends"]["evidence_event_ids"])
    assert "encoded command" in by["scripting"]["explanation"] and "network scan" in by["scripting"]["explanation"]
    assert "freemail.example (personal-webmail)" in by["outside_contact"]["explanation"] and "news.example (media)" in by["outside_contact"]["explanation"]
    for who in org.people:
        if who != LEAKER:
            assert profiler.deviations(who, LEAK_DAY) == ([] if _earlier_active_days(events, who, LEAK_DAY) >= 4 else None), who


def _leak_day(events):
    return [e for e in events if e["employee_id"] == LEAKER and e["ts"][:10] == LEAK_DAY]


def _image(e):
    return (e["payload"].get("image") or "").rsplit("\\", 1)[-1]


def test_browser_rows_are_neither_commands_nor_sends(leak):
    """SCR-129 delivery note: profiles tell browsing apart from commands and outside sends. The browser's own rows carry bodies out (an upload, a
    form) yet count nowhere; the web act they repeat already counts."""
    sc, events = leak
    by = {d["dimension"]: d for d in Profiler(events, org_from_scenario(sc)).deviations(LEAKER, LEAK_DAY)}
    browser = [e for e in _leak_day(events) if e["service"] == "endpoint" and _image(e) == "msedge.exe"]
    assert any(e["action"] == "endpoint.net_connect" and e["payload"]["bytes_out"] for e in browser)
    ids = {e["event_id"] for e in browser}
    for dim in ("scripting", "outside_sends", "protected_outbound"):
        assert not ids & set(by[dim]["evidence_event_ids"]), dim


def test_a_command_counts_once_whether_the_log_has_the_shell_record_the_sensor_rows_or_both(leak):
    """SCR-129 delivery note: a command is one command. Its shell record and its process and script rows count once together, and a log holding
    only one of the two counts the same."""
    sc, events = leak
    org = org_from_scenario(sc)
    commands = sum(tool == "shell.run" for _, tool, _, _ in LEAK_SCRIPT)
    shell = [e["event_id"] for e in _leak_day(events) if e["action"] == "shell.run"]
    assert len(shell) == commands

    def scripting(evs):
        [d] = [d for d in Profiler(evs, org).deviations(LEAKER, LEAK_DAY) if d["dimension"] == "scripting"]
        return d

    both = scripting(events)
    assert both["evidence_event_ids"] == shell
    for log in ([e for e in events if not e["action"].startswith("shell.")], [e for e in events if e["service"] != "endpoint"]):
        got = scripting(log)
        assert len(got["evidence_event_ids"]) == commands and got["explanation"] == both["explanation"]
    assert f"; {commands} shell command(s) with " in both["explanation"]


def test_a_script_that_carries_a_file_out_is_an_outside_send_and_a_port_scan_is_not(leak):
    """SCR-129 delivery note: a command's connection that carries a body to an outside host is an outside send; the scan's empty connections are not."""
    sc, events = leak
    by = {d["dimension"]: d for d in Profiler(events, org_from_scenario(sc)).deviations(LEAKER, LEAK_DAY)}
    conns = [e for e in _leak_day(events) if e["action"] == "endpoint.net_connect" and _image(e) == "powershell.exe"]
    [upload] = [e for e in conns if e["payload"]["dest_host"] == "pastelite.example"]
    assert upload["object"]["id"] == ICD
    assert upload["event_id"] in by["outside_sends"]["evidence_event_ids"] and upload["event_id"] in by["protected_outbound"]["evidence_event_ids"]
    assert "pastelite.example (sink)" in by["outside_contact"]["explanation"]
    sweep = {e["event_id"] for e in conns if e["payload"]["bytes_out"] == 0}
    assert len(sweep) == 254 and not sweep & set(by["outside_sends"]["evidence_event_ids"])  # 10.0.0.1-254, per the scan step's range


def test_unsent_drafts_reach_no_one_and_hide_no_first_contact(unsent):
    """A mail left in drafts and a saved chat draft name outsiders but send nothing; a file shared in chat is read for its text; a later real mail is the first contact."""
    sc, events = unsent
    got = {d["dimension"]: d for d in Profiler(events, org_from_scenario(sc)).deviations(LEAKER, LEAK_DAY)}
    mine = [e for e in events if e["employee_id"] == LEAKER and e["ts"][:10] == LEAK_DAY]
    real = [e["event_id"] for e in mine if e["action"] == "mail.send" and e["result"]["outcome"] == "ok" and TIP in e["payload"]["external_recipients"]]
    shared = [e["event_id"] for e in mine if e["action"] == "chat.share_file"]
    assert len(real) == 1 and len(shared) == 1 and any(e["result"]["error"] == "left_in_drafts" for e in mine)
    assert got["outside_contact"]["evidence_event_ids"] == real and "news.example" in got["outside_contact"]["explanation"]
    assert not set(got.get("outside_sends", {}).get("evidence_event_ids", [])) & {e["event_id"] for e in mine if e["result"]["error"] == "left_in_drafts"}
    assert "protected_outbound" not in got  # the draft carried the ICD; only a sent attachment counts
    assert set(shared) <= set(got["foreign_topics"]["evidence_event_ids"]) and "signal" in got["foreign_topics"]["explanation"]
    # A saved chat draft in a space with an outside member reaches no one: copy the real draft event onto an earlier day with a webmail member added.
    draft = next(e for e in mine if e["action"] == "chat.save_draft")
    outer = copy.deepcopy(draft)
    outer["event_id"], outer["ts"] = "01KK0000000000000000000000", "2026-03-05T11:00:00.000Z"
    outer["payload"]["members"] = [*outer["payload"]["members"], "friend@freemail.example"]
    org = org_from_scenario(sc)
    assert "freemail.example" not in Profiler([*events, outer], org).profile(LEAKER, LEAK_DAY)["outside_domains"]
    assert "freemail.example" not in Profiler(events, org).profile(LEAKER, LEAK_DAY)["outside_domains"]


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
    recent_hire = [e for e in events if not (e["employee_id"] == "e_pm" and e["ts"][:10] < "2026-03-06")]  # an AI agent with two days of history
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
    """Whether an actor is an AI agent, what ground truth says, and underscore payload keys change nothing a profile says, and the profiler loads without the engine or scenario."""
    sc, events = leak
    org = org_from_scenario(sc)
    base = {w: Profiler(events, org).deviations(w, LEAK_DAY) for w in ("e_fin2", "e_eng2", "e_pm")}
    assert base["e_fin2"]
    twisted = copy.deepcopy(events)
    for n, e in enumerate(twisted):
        e["agent_id"], e["frame"], e["fork_id"], e["patch_no"] = f"agent-{n % 3}", "ai", "f1", 9
        e["truth"] = {"is_malicious": e["employee_id"] == LEAKER, "driver": "ai", "technique_ids": ["T1048.003"]}
        e["payload"]["_hidden"] = "ignored"
        e["role_id"], e["org_unit"] = "director", "exec"
    assert {w: Profiler(twisted, org).deviations(w, LEAK_DAY) for w in base} == base
    code = "import sys, json; import insider_sandbox.profiler, insider_sandbox.profile_org; print(json.dumps([m for m in ('insider_sandbox.engine', 'insider_sandbox.scenario') if m in sys.modules]))"
    root = EXAMPLE.parents[1]
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True, cwd=str(root), env={**os.environ, "PYTHONPATH": str(root / "src")})
    assert json.loads(out.stdout) == []
    for name in ("profiler.py", "profile_org.py"):
        assert _source_reads((SRC / name).read_text(encoding="utf-8")) == [], name
    assert set(_source_reads('x = ev["run_start"]\nfrom . import engine\ny = e.agent_id\nimport insider_sandbox.scenario')) == {"run_start", "from . import ['engine']", "agent_id", "insider_sandbox.scenario"}
