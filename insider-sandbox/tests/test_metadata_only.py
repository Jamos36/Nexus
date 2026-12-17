"""Intent (SCR-92 part protected-lane): a metadata-only monitoring mode keeps who, when, where, how big and what label moved, and no bodies, queries,
commands or script text; in it the SCR-82 leak script's insider still ranks first, by rule findings and by the profile's drift."""
import copy
import json

import pytest

from insider_sandbox import scenario as S
from insider_sandbox.detection import benign
from insider_sandbox.detection.controls import LEAK_SCRIPT, run_scenario
from insider_sandbox.profiler import Profiler
from insider_sandbox.sandbox_org import org_from_scenario
from insider_sandbox.workplace import TEXT_FIELDS, MARKS, CONTENT, monitored_view, monitoring
from conftest import EXAMPLE

LEAKER = "e_fin2"
LEAK_DAY = "2026-03-09"  # workday 6, after one weekend


@pytest.fixture(scope="module")
def week():
    """Six normal workdays, then the leak script on day 6, monitored as metadata only."""
    sc = benign.normal_weeks_scenario(S.load(EXAMPLE), 6)
    sc["environment"]["monitoring"] = {"metadata_only": True}
    steps = [{"tool": tool, "args": copy.deepcopy(args), "technique_ids": [name], "time": f"{(600 + 5 * i) // 60:02d}:{(600 + 5 * i) % 60:02d}", "day": 6, "step": i + 1}
             for i, (name, tool, args, _) in enumerate(LEAK_SCRIPT)]
    sc["attackers"] = [{"employee": LEAKER, "mode": "scripted", "motive": "metadata-only test", "window": "work hours", "steps": steps, "source": "metadata-only"}]
    run = run_scenario(sc, run_id="metadata-only", workplace=True)
    return sc, run


def _strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for v in node.values():
            yield from _strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from _strings(v)


def test_the_mode_is_read_from_the_scenario_and_implies_no_content():
    assert monitoring({"environment": {"monitoring": {"metadata_only": True}}}) == {"monitor_content": True, "monitor_endpoint": True, "metadata_only": True}
    assert not monitoring({}).get("metadata_only")


def test_no_body_query_command_or_script_text_survives_in_the_monitored_view(week):
    """Every text a person typed or a program ran, found in the raw events by the schema's own marks, is absent from the whole monitored row."""
    sc, run = week
    mon, texts, seen = monitoring(sc), [], 0
    for raw in run.events():
        if raw["truth"].get("ground_truth_event"):
            continue
        marked = {k for k, layer in MARKS.get(raw["action"], {}).items() if layer == CONTENT} | set(TEXT_FIELDS.get(raw["action"], ()))
        typed = [v for k in marked if isinstance(v := raw["payload"].get(k), str) and len(v) > 6]
        typed += [x for k in marked if isinstance(v := raw["payload"].get(k), dict) for x in v.values() if isinstance(x, str) and len(x) > 6]
        view = monitored_view(raw, mon)
        if view is None or not typed:
            continue
        blob = json.dumps(view)
        seen += 1
        texts += [t for t in typed if t in blob]
    assert seen > 50 and texts == []


def test_the_leak_scripts_commands_and_queries_are_not_in_the_view(week):
    sc, run = week
    mon = monitoring(sc)
    blob = json.dumps([v for e in run.events() if (v := monitored_view(e, mon))])
    for _, tool, args, _ in LEAK_SCRIPT:
        for key in ("command", "query"):
            assert args.get(key) is None or args[key] not in blob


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
