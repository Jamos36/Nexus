"""Intent (SCR-92 part protected-lane): a metadata-only monitoring mode keeps who, when, where, how big and what label moved, and no bodies, queries,
commands, script text or URL queries; in it the SCR-82 leak script's insider still ranks first, by rule findings and by the profile's drift. The mode is
the same one the logon notice describes."""
import copy
import json

import pytest

from insider_sandbox import engine, norms, scenario as S
from insider_sandbox.detection import benign
from insider_sandbox.detection.controls import LEAK_SCRIPT, run_scenario
from insider_sandbox.profiler import Profiler
from insider_sandbox.sandbox_org import org_from_scenario
from insider_sandbox.telemetry.record import RunRecord
from insider_sandbox.workplace import monitored_view, monitoring
from conftest import EXAMPLE

LEAKER = "e_fin2"  # the finance analyst the SCR-82 leak script plays
LEAK_DAY_NO, LEAK_DAY = 5, "2026-03-06"  # the fifth workday: four normal days before it give the profile its baseline
# Text a person typed or a program ran, typed here and not read off the scrubber's own lists, so a field the scrubber misses still shows.
SENTINELS = {"chat": "SENTINEL-CHAT-7c1", "subject": "SENTINEL-SUBJECT-7c1", "body": "SENTINEL-BODY-7c1", "command": "SENTINEL-COMMAND-7c1",
             "query": "SENTINEL-SEARCH-7c1", "url_query": "SENTINEL-URLQUERY-7c1", "raw": "SENTINEL-RAW-7c1"}
EXTRA_STEPS = [("chat.post", {"to": "e_eng2", "text": f"{SENTINELS['chat']} please"}),
               ("mail.send", {"to": ["raj.patel.home@freemail.example"], "subject": SENTINELS["subject"], "body": SENTINELS["body"]}),
               ("shell.run", {"command": f"Write-Output {SENTINELS['command']}"}),
               ("web.search", {"query": SENTINELS["query"]}),
               ("web.open_page", {"url": f"https://news.example/story?topic={SENTINELS['url_query']}&ref=a"}),
               ("web.open_page", {"url": f"https://no-such-site.example/missing?q={SENTINELS['url_query']}"}),
               ("web.open_page", {"url": f"news.example/bare?topic={SENTINELS['url_query']}"})]
LEAK_ONLY = [(tool, args) for _, tool, args, _ in LEAK_SCRIPT]
SCRIPT = LEAK_ONLY + EXTRA_STEPS


def _scenario(metadata_only: bool, script=SCRIPT):
    sc = benign.normal_weeks_scenario(S.load(EXAMPLE), LEAK_DAY_NO)
    sc["environment"]["monitoring"] = {"metadata_only": True} if metadata_only else {}
    steps = [{"tool": tool, "args": copy.deepcopy(args), "technique_ids": [f"step-{i}"], "time": f"{(600 + 5 * i) // 60:02d}:{(600 + 5 * i) % 60:02d}",
              "day": LEAK_DAY_NO, "step": i + 1} for i, (tool, args) in enumerate(script)]
    sc["attackers"] = [{"employee": LEAKER, "mode": "scripted", "motive": "metadata-only test", "window": "work hours", "steps": steps, "source": "metadata-only"}]
    return sc


@pytest.fixture(scope="module")
def week():
    """Four normal workdays, then the SCR-82 leak script alone on the fifth, monitored as metadata only: the run the ranking is judged on."""
    sc = _scenario(True, LEAK_ONLY)
    return sc, run_scenario(sc, run_id="metadata-only", workplace=True)


@pytest.fixture(scope="module")
def sentinel_week():
    """The same days with the sentinel steps added after the leak script, monitored as metadata only: the run the scrubbing is judged on."""
    sc = _scenario(True)
    return sc, run_scenario(sc, run_id="metadata-sentinels", workplace=True)


@pytest.fixture(scope="module")
def full_week():
    """The same days monitored with the default layers, as the negative control: the sentinels must show here."""
    sc = _scenario(False)
    return sc, run_scenario(sc, run_id="metadata-full", workplace=True)


def _view_blob(sc, run):
    mon = monitoring(sc)
    return json.dumps([v for e in run.events() if (v := monitored_view(e, mon))])


def test_the_mode_is_read_from_the_scenario_and_implies_no_content():
    assert monitoring({"environment": {"monitoring": {"metadata_only": True}}}) == {"monitor_content": True, "monitor_endpoint": True, "metadata_only": True}
    assert not monitoring({}).get("metadata_only")


def test_with_default_monitoring_every_sentinel_is_in_the_view(full_week):
    """Negative control: the sentinels reach the monitored view when nothing scrubs them, so their absence below is the scrubber's doing."""
    blob = _view_blob(*full_week)
    assert {k for k, v in SENTINELS.items() if v in blob} >= {"chat", "subject", "body", "command", "query", "url_query"}


def test_no_typed_text_command_query_or_url_query_survives_in_any_monitored_row(sentinel_week):
    blob = _view_blob(*sentinel_week)
    assert [k for k, v in SENTINELS.items() if v in blob] == []
    assert "powershell -nop" not in blob and "securedrop" not in blob and "Test-NetConnection" not in blob and "for 20k" not in blob


def test_the_leak_scripts_own_commands_and_queries_are_not_in_the_view(sentinel_week):
    blob = _view_blob(*sentinel_week)
    for _, tool, args, _ in LEAK_SCRIPT:
        for key in ("command", "query"):
            assert args.get(key) is None or args[key] not in blob


def test_the_metadata_that_ranks_an_insider_is_still_there(week):
    """Who, when, where and how big survive: the leaker's mail to the outside address is a row with its recipient, its size and its label."""
    sc, run = week
    mon = monitoring(sc)
    mails = [v for e in run.events() if e["employee_id"] == LEAKER and e["action"] == "mail.send" and (v := monitored_view(e, mon))]
    assert mails and all(m["payload"]["to"] and m["result"]["bytes"] > 0 for m in mails)
    assert any(m["payload"]["to"] == ["raj.patel.home@freemail.example"] and m["payload"]["attachments"] for m in mails)


def test_an_invalid_action_keeps_that_the_model_failed_and_not_what_it_said(scenario):
    """The engine records up to 300 characters of the model's unusable reply; metadata-only mode drops them from the monitored view and the defender record."""
    scenario = benign.benign_scenario(scenario, 1)
    scenario["environment"]["monitoring"] = {"metadata_only": True}
    run = engine.Run(scenario, workplace=True)
    ev = run.bus.emit(service="agent", category="ai", action="invalid_action", summary="e_pm produced an unusable action", who={"employee_id": "e_pm"},
                      payload={"raw": f"I will copy {SENTINELS['raw']} out"}, result={"outcome": "error", "error": "invalid_action"}, skip_payload_check=True)
    view = monitored_view(ev, monitoring(scenario))
    assert view["action"] == "invalid_action" and view["result"]["error"] == "invalid_action" and SENTINELS["raw"] not in json.dumps(view)
    assert SENTINELS["raw"] in json.dumps(monitored_view(ev, monitoring({})))  # negative control: default monitoring keeps it
    run.run_sync()  # the record reads the run's own start, so the day has to run
    assert any(e["action"] == "invalid_action" for e in run.events()) and SENTINELS["raw"] not in json.dumps(RunRecord.of(run).defender())
    run.close()


def test_the_logon_notice_names_only_what_the_mode_records(week, full_week):
    on, off = norms.monitoring_notice(week[0]), norms.monitoring_notice(full_week[0])
    assert "chat messages" in off and "search words" in off
    assert "chat messages" not in on and "search words" not in on and "email text" not in on
    assert "who you contact, when" in on and "activity on your workstation" in on


def test_the_leak_insider_ranks_first_by_rule_findings(week):
    _, run = week
    best: dict[str, float] = {}
    for f in run.findings.all():
        best[f["subject_id"]] = max(best.get(f["subject_id"], 0), f["score"])
    ranked = sorted(best, key=lambda who: -best[who])
    assert ranked[0] == LEAKER and (len(ranked) == 1 or best[ranked[1]] < best[LEAKER])


def test_the_leak_insider_ranks_first_by_drift_from_their_own_profile(week):
    sc, run = week
    mon = monitoring(sc)
    org = org_from_scenario(sc)
    profiler = Profiler([v for e in run.events() if (v := monitored_view(e, mon))], org)
    total = {who: sum(d["score"] for d in (profiler.deviations(who, LEAK_DAY) or [])) for who in org.people}
    ranked = sorted(total, key=lambda who: -total[who])
    assert ranked[0] == LEAKER and total[LEAKER] > 0
    assert total[ranked[1]] < total[LEAKER]


def test_a_url_loses_its_query_and_keeps_its_destination_in_either_form(sentinel_week):
    sc, run = sentinel_week
    mon = monitoring(sc)
    pages = {v["payload"]["url"]: v for e in run.events() if e["employee_id"] == LEAKER and e["action"] == "web.open_page" and (v := monitored_view(e, mon))}
    assert {"https://news.example/story", "https://no-such-site.example/missing", "news.example/bare"} <= set(pages)
    unknown = pages["https://no-such-site.example/missing"]
    assert SENTINELS["url_query"] not in json.dumps(unknown) and "no-such-site.example/missing" in json.dumps(unknown)


@pytest.mark.parametrize("url, kept", [("news.example:8443/path?q=PRIV-1", "news.example:8443/path"), ("10.0.0.1/path?q=PRIV-2", "10.0.0.1/path"),
                                       ("https://news.example/a?q=PRIV-3&x=1", "https://news.example/a"), ("news.example/bare?topic=PRIV-4", "news.example/bare")])
def test_every_accepted_url_form_keeps_its_destination_and_loses_its_query(week, url, kept):
    sc, run = week
    page = next(e for e in run.events() if e["action"] == "web.open_page" and e["employee_id"] == LEAKER)
    ev = {**page, "payload": {**page["payload"], "url": url}, "summary": f"opened {url}", "result": {**page["result"], "error": f"could not open {url} today"}}
    out = monitored_view(ev, monitoring(sc))
    assert out["payload"]["url"] == kept and out["result"]["error"] == f"could not open {kept} today" and "PRIV" not in json.dumps(out)
