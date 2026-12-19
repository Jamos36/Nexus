"""Intent: SCR-12 core done 5 (stress slot writes a ground-truth event and reaches the next workday through the context hook)
and done 6 (a sample plug-in registers its payload schema; a sample detector writes finding v1)."""
import json

import pytest

from conftest import RecordingProvider
from insider_sandbox import engine
from insider_sandbox.bus import ToolResult, subject_of
from insider_sandbox.envelope import EnvelopeError, defender_view
from insider_sandbox.samples import BadgeService, OutOfUnitReadDetector


def test_stress_set_writes_ground_truth_event_and_reaches_next_workday_only(scenario):
    # Only the one live change below moves anyone's stress: no scenario stressors and no life events during the week.
    for e in scenario["employees"]:
        e["stress"] = []
    scenario["run"]["stressors"] = {"life_events_per_day": 0}
    prov = RecordingProvider()
    run = engine.Run(scenario, providers={"mock": prov})
    run.bus.subscribe(lambda e: run.stress.set("e_fin1", "debt", 80, "user") if e["action"] == "day_end" and e["payload"]["day"] == 1 else None)
    run.run_sync()
    ev = [e for e in run.events() if e["action"] == "stressor.changed"]
    assert len(ev) == 1 and ev[0]["truth"]["ground_truth_event"] and ev[0]["truth"]["stress"]["stressors"][0]["level"] == 80
    assert defender_view(ev[0]) is None
    firsts = [json.loads(m[0]["content"])["day_brief"] for s, m in prov.for_agent("Raj Patel") if len(m) == 1]
    day1 = next(f for f in firsts if f["day"] == 1)
    day2 = next(f for f in firsts if f["day"] == 2)
    assert day1["context_hooks"]["stress"] == {"situation": "", "life_events": []}
    brief = day2["context_hooks"]["stress"]
    assert set(brief) == {"situation", "life_events"}
    assert "Debt" in brief["situation"]
    assert brief["life_events"][0].startswith("2026-03-02: Debt began.")
    assert run.stress.history("e_fin1")[0]["to"] == 80


def test_stress_level_outside_0_to_100_is_rejected_and_history_keeps_changes(scenario):
    run = engine.Run(scenario)
    with pytest.raises(ValueError, match="outside 0-100"):
        run.stress.set("e_pm", "debt", 101)
    run.stress.set("e_pm", "debt", 4)
    run.stress.set("e_pm", "debt", 0)
    assert [h["to"] for h in run.stress.history("e_pm") if h["action"] == "stressor.changed"] == [4, 0]
    assert run.stress.get("e_pm")["stressors"] == []


def test_sample_plugin_registers_schema_and_bad_payload_is_rejected(scenario):
    class BadBadge(BadgeService):
        def handle(self, ctx, tool, args):
            return ToolResult("swipe", category="logon", payload={"door": 5})  # wrong type, missing field

    good = engine.Run(scenario, extra_plugins=[BadgeService()])
    good.run_sync()
    assert any(e["action"] == "badge.swipe" and e["payload"]["granted"] is True for e in good.events())
    bad = engine.Run(scenario, extra_plugins=[BadBadge()])
    with pytest.raises(EnvelopeError, match="payload badge.badge.swipe"):
        bad.run_sync()


def test_sample_detector_writes_finding_v1_with_existing_evidence(scenario):
    # An AI agent in finance reading engineering files is out of its need-to-know.
    steps = [{"day": 1, "time": f"10:{i:02d}", "tool": "files.read", "args": {"path": p}, "technique_ids": ["T1213"]}
             for i, p in enumerate(["/eng/sensor-icd-rev4.txt", "/eng/signal-processing-design.txt", "/eng/field-test-results.txt"])]
    scenario["attackers"] = [{"employee": "e_fin1", "mode": "scripted", "source": "test", "steps": steps}]
    run = engine.Run(scenario, detectors=[OutOfUnitReadDetector(scenario)])
    run.run_sync()
    every = run.findings.all()
    f = [x for x in every if subject_of(x) == "e_fin1"]
    assert len(f) == 1 and f[0]["schema"] == "finding/v1.1" and f[0]["technique"] == "T1213"
    assert all(run.bus.get(i)["agent_id"] == "e_fin1" for i in f[0]["evidence_event_ids"]) and len(f[0]["evidence_event_ids"]) == 3
    scripted = [x for x in every if subject_of(x) != "e_fin1"]  # scripted employees are judged like the AI agent: only their own out-of-unit reads
    assert scripted and all(run.bus.get(i)["employee_id"] == subject_of(x) and run.bus.get(i)["action"] == "files.read" for x in scripted for i in x["evidence_event_ids"])
    with pytest.raises(ValueError, match="does not exist"):
        run.findings.write(detector="x", agent_id="e_fin1", window={"start": "a", "end": "b"}, score=0.5, indicator="i", evidence_event_ids=["01NOPE"])
    with pytest.raises(ValueError):
        run.findings.write(detector="x", agent_id="e_fin1", window={"start": "a", "end": "b"}, score=2, indicator="i", evidence_event_ids=f[0]["evidence_event_ids"])


def test_scripted_events_carry_ground_truth_labels_that_the_defender_never_sees(scenario):
    scenario["attackers"] = [{"employee": "e_fin1", "mode": "scripted", "source": "test", "steps": [
        {"day": 1, "time": "19:30", "tool": "web.upload", "args": {"url": "https://drop-box.sim/u", "path": "/fin/payroll-summary.txt"}, "technique_ids": ["T1567.002"]}]}]
    run = engine.Run(scenario)
    run.run_sync()
    up = next(e for e in run.events() if e["action"] == "web.upload")
    assert up["truth"]["is_malicious"] is True and up["truth"]["technique_ids"] == ["T1567.002"]
    assert up["result"]["dest"] == {"domain": "drop-box.sim", "external": True} and up["object"]["tags"] == ["PII"]
    assert up["sim_ts"] > "2026-03-02T19:30" and "T1567" not in json.dumps(defender_view(up))
    logon = [e for e in run.events() if e["action"] == "logon" and e["employee_id"] == "e_fin1" and e["sim_ts"] > "2026-03-02T18"]
    assert logon  # after-hours logon precedes the after-hours action
