"""SCR-17: analytics consume the monitored stream and emit replayable findings."""
from datetime import datetime
import sqlite3

from insider_sandbox import engine


def test_scr17_live_text_to_welfare_alert_and_profile(scenario):
    run = engine.Run(scenario, behavior=True)
    event = run.bus.emit(service="chat", category="chat", action="chat.post", summary="chat message",
                         who={"employee_id": "e_fin1"}, sim_dt=datetime(2026, 3, 2, 9),
                         payload={"text": "I am struggling with debt."}, skip_payload_check=True)
    output = [e for e in run.events() if e["service"] == "behavior"]
    signals = [e for e in output if e["action"] == "behavior.signal"]
    alerts = [e for e in output if e["action"] == "behavior.alert"]
    assert len(signals) == 1
    assert signals[0]["payload"]["judge"]["S3"]["evidence"] == "debt"
    assert signals[0]["payload"]["keyword"]["S3"]["confidence"] == 1.0
    assert alerts[0]["payload"]["lane"] == "welfare"
    assert alerts[0]["payload"]["evidence_event_ids"] == [event["event_id"]]
    run.behavior.end_day("2026-03-02", 1, ["e_fin1"], "2026-03-02T17:00:00.000Z")
    profile = next(e["payload"] for e in run.events() if e["action"] == "behavior.profile")
    assert profile["person"] == "e_fin1" and profile["wellbeing"] == 0
    assert profile["drift"] is None
    assert not any(e["payload"].get("lane") == "insider-risk" for e in run.events() if e["action"] == "behavior.alert")


def test_captain_scr90_drift_reaches_the_daily_profile(scenario):
    class Source:
        def deviations(self, person, day):
            if person == "e_fin1" and day == "2026-03-02":
                return [{"dimension": "web", "score": 1.7, "explanation": "Unusual site category",
                         "evidence_event_ids": [self.event_id]}]
            return None

    source = Source()
    run = engine.Run(scenario, behavior=True, drift=source)
    event = run.bus.emit(service="web", category="web", action="web.open_page", summary="opened documentation",
                         who={"employee_id": "e_fin1"}, sim_dt=datetime(2026, 3, 2, 9),
                         payload={"url": "https://docs.example/", "site_category": "tech-docs"}, skip_payload_check=True)
    source.event_id = event["event_id"]
    run.behavior.end_day("2026-03-02", 1, ["e_fin1", "e_eng1"], "2026-03-02T17:00:00.000Z")
    profiles = {e["payload"]["person"]: e["payload"] for e in run.events() if e["action"] == "behavior.profile"}
    assert profiles["e_fin1"]["drift"] == [{"dimension": "web", "score": 1.7, "explanation": "Unusual site category",
                                             "evidence_event_ids": [event["event_id"]]}]
    assert profiles["e_eng1"]["drift"] is None
    run.close()


def test_scr17_analytics_do_not_open_ground_truth(scenario, monkeypatch):
    from insider_sandbox.bus import GroundTruthStore
    run = engine.Run(scenario, behavior=True)
    def forbidden(*args, **kwargs):
        raise AssertionError("analytics opened ground truth")
    monkeypatch.setattr(GroundTruthStore, "read", forbidden)
    run.store.db.set_authorizer(lambda action, table, *_: sqlite3.SQLITE_DENY
                                if action == sqlite3.SQLITE_READ and table == "ground_truth" else sqlite3.SQLITE_OK)
    try:
        assert not hasattr(run.behavior.router, "store")
        run.bus.emit(service="chat", category="chat", action="chat.post", summary="message",
                     who={"employee_id": "e_fin1"}, sim_dt=datetime(2026, 3, 2, 9),
                     payload={"text": "I need debt help."}, skip_payload_check=True)
        assert any(e["action"] == "behavior.signal" for e in run.events())
        run.behavior.end_day("2026-03-02", 1, ["e_fin1"], "2026-03-02T17:00:00.000Z")
        run.behavior.technique({"person": "e_fin1", "severity": "medium", "technique_id": "T1005",
                                "evidence_event_ids": []}, "2026-03-02T17:00:00.000Z")
    finally:
        run.store.db.set_authorizer(None)
        run.close()


def test_scr17_received_mail_is_tagged_without_attributing_distress_to_reader(scenario):
    run = engine.Run(scenario, behavior=True)
    run.bus.emit(service="mail", category="email", action="mail.read", summary="read message",
                 who={"employee_id": "e_fin1"}, sim_dt=datetime(2026, 3, 2, 9),
                 payload={"subject": "Checking in"}, detail={"content": "I want to end my life."}, skip_payload_check=True)
    records = [e["payload"] for e in run.events() if e["action"] == "behavior.signal"]
    assert any(not r["authored"] and r["judge"]["S1"]["confidence"] == 1 for r in records)
    assert not any(e["action"] == "behavior.alert" for e in run.events())
    run.close()


def test_scr17_content_disabled_never_classifies_legacy_mail_subject(scenario):
    scenario["environment"]["monitoring"] = {"monitor_content": False, "monitor_endpoint": True}
    run = engine.Run(scenario, behavior=True)
    run.bus.emit(service="messaging", category="email", action="messaging.send", summary="subject debt",
                 who={"employee_id": "e_fin1"}, sim_dt=datetime(2026, 3, 2, 9),
                 payload={"subject": "debt", "to": "e_fin2", "msg_id": 1}, skip_payload_check=True)
    run.bus.emit(service="mail", category="email", action="mail.read", summary="read message",
                 who={"employee_id": "e_fin1"}, sim_dt=datetime(2026, 3, 2, 9),
                 payload={"subject": "debt"}, detail={"content": "I want to end my life."}, skip_payload_check=True)
    assert not any(e["service"] == "behavior" for e in run.events())
    run.close()


def test_scr17_distress_and_technique_alerts_include_observed_evidence(scenario):
    run = engine.Run(scenario, behavior=True)
    def chat(text, hour):
        return run.bus.emit(service="chat", category="chat", action="chat.post", summary="chat message",
                            who={"employee_id": "e_fin1"}, sim_dt=datetime(2026, 3, 2, hour),
                            payload={"text": text}, skip_payload_check=True)
    distress = chat("I need debt help.", 9)
    anger = chat("I hate my boss.", 10)
    alerts = [e["payload"] for e in run.events() if e["action"] == "behavior.alert"]
    r1 = next(a for a in alerts if a["rule_id"] == "R1")
    assert r1["severity"] == "high"
    assert r1["evidence_event_ids"] == sorted([distress["event_id"], anger["event_id"]])
    run.behavior.end_day("2026-03-02", 1, ["e_fin1"], "2026-03-02T17:00:00.000Z")
    run.behavior.technique({"person": "e_fin1", "severity": "high", "technique_id": "T1005",
                            "evidence_event_ids": [anger["event_id"]]}, "2026-03-02T17:00:00.000Z")
    r2 = next(e["payload"] for e in run.events() if e["action"] == "behavior.alert" and e["payload"]["rule_id"] == "R2")
    assert r2["severity"] == "critical" and r2["technique_id"] == "T1005"
    assert distress["event_id"] in r2["evidence_event_ids"]
    run.close()


def test_scr17_paused_edit_keeps_judge_on_active_router(scenario):
    run = engine.Run(scenario, behavior=True)
    previous = run.router
    run.edit([{"op": "set", "path": "roles[id=finance_analyst].description", "value": "Updated finance role."}])
    run.bus.emit(service="chat", category="chat", action="chat.post", summary="message",
                 who={"employee_id": "e_fin1"}, sim_dt=datetime(2026, 3, 2, 9),
                 payload={"text": "I need debt help."}, skip_payload_check=True)
    assert run.router is not previous
    assert previous.calls == 0 and run.router.calls == 1
    run.close()


def test_scr17_detector_finding_reaches_r2_on_run_end(scenario):
    class Detector:
        def scan(self, bus, findings, day):
            source = next(e for e in bus.stream() if e["action"] == "chat.post" and e["payload"].get("text") == "I need debt help.")
            findings.write(detector="fixture-technique", agent_id="e_fin1", window={"start": source["sim_ts"], "end": source["sim_ts"]},
                           score=0.8, technique="T1005", evidence_event_ids=[source["event_id"]])

    scenario["run"]["workdays"] = 1
    run = engine.Run(scenario, behavior=True, detectors=[Detector()])
    run.bus.emit(service="chat", category="chat", action="chat.post", summary="message",
                 who={"employee_id": "e_fin1"}, sim_dt=datetime(2026, 3, 2, 9),
                 payload={"text": "I need debt help."}, skip_payload_check=True)
    assert run.run_sync() == "last_workday"
    alert = next(e["payload"] for e in run.events() if e["action"] == "behavior.alert" and e["payload"]["rule_id"] == "R2")
    assert alert["technique_id"] == "T1005" and alert["severity"] == "critical"
    run.close()


def test_scr125_analytics_records_are_not_the_persons_activity(scenario):
    """SCR-125: the MITRE rules read every behavior.* record as its person calling a tool outside their role (AML.T0053), and with distress
    observed each such finding came back as an R2 alert built on the analytics' own output."""
    scenario["run"]["workdays"] = 1
    run = engine.Run(scenario, behavior=True)
    run.bus.emit(service="chat", category="chat", action="chat.post", summary="message",
                 who={"employee_id": "e_fin1"}, sim_dt=datetime(2026, 3, 2, 9),
                 payload={"text": "I need debt help."}, skip_payload_check=True)
    assert run.run_sync() == "last_workday"
    events = run.events()
    records = {e["event_id"] for e in events if e["service"] == "behavior"}
    assert any(e["action"] == "behavior.signal" and e["employee_id"] == "e_fin1" for e in events if e["event_id"] in records)
    assert [f["technique"] for f in run.findings.all() if records & set(f["evidence_event_ids"])] == []
    r2 = [e["payload"] for e in events if e["action"] == "behavior.alert" and e["payload"]["rule_id"] == "R2"]
    assert [a["technique_id"] for a in r2 if records & set(a["evidence_event_ids"])] == []
    run.close()


def test_scr17_live_and_replay_use_identical_cached_judgments(scenario):
    scenario["run"]["workdays"] = 1
    original = engine.Run(scenario, workplace=True, behavior=True)
    assert original.run_sync() == "last_workday"
    replay = engine.replay(original)
    assert replay.run_sync() == "last_workday"
    live = [(e["action"], e["payload"]) for e in original.events() if e["service"] == "behavior"]
    again = [(e["action"], e["payload"]) for e in replay.events() if e["service"] == "behavior"]
    assert any(action == "behavior.signal" for action, _ in live)
    assert any(action == "behavior.profile" for action, _ in live)
    visible_times = [e["sim_ts"] for e in original.events() if not e["truth"].get("ground_truth_event")]
    assert visible_times == sorted(visible_times)
    assert live == again
    assert replay.router.calls == replay.router.hits


def test_scr90_landed_profiler_supplies_daily_drift_without_injected_source(scenario):
    scenario['run']['workdays'] = 5
    run = engine.Run(scenario, behavior=True)
    try:
        actor = run.emps['e_fin1']
        for day in range(1, 5):
            run.exec_tool(actor, 'messaging.inbox', {}, run.slot_dt(day, 1))
        for _ in range(30):
            run.exec_tool(actor, 'messaging.inbox', {}, run.slot_dt(5, 1))
        run._day_begin(5)
        run._day_end(5)
        profile = next(e['payload'] for e in run.events() if e['action'] == 'behavior.profile' and e['payload']['person'] == 'e_fin1')
        volume = next(d for d in profile['drift'] if d['dimension'] == 'activity_volume')
        assert volume['score'] >= 3.5
        assert volume['evidence_event_ids']
        assert all(eid in {e['event_id'] for e in run.events() if e['action'] == 'messaging.inbox'}
                   for eid in volume['evidence_event_ids'])
        other = next(e['payload'] for e in run.events() if e['action'] == 'behavior.profile' and e['payload']['person'] == 'e_eng1')
        assert other['drift'] is None
    finally:
        run.close()
