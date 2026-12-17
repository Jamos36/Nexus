"""Intent (SCR-92 part protected-lane; checklist item "retention per layer with legal holds"): raw logs, observed events, profiles, findings and cases each
have their own retention period; a purge job deletes only what a layer's period has outlived; a legal hold stops it; every purge call is logged."""
import json
from datetime import datetime

import pytest

from insider_sandbox import engine, retention
from insider_sandbox.cli import main
from insider_sandbox.retention import RetentionPolicy

NOW = "2026-06-01T00:00:00.000Z"
# Ages from NOW: 4, 12, 52 and 91 days. With the periods below, raw logs (5 days) keep only the first day, observed events (20) the first two, profiles (60)
# the first three, findings (80) the first three, and cases (100) those closed in the last 100 days.
DAYS = {"raw_logs": 5, "observed_events": 20, "profiles": 60, "findings": 80, "cases": 100}
WHEN = {"A": datetime(2026, 5, 28, 9), "B": datetime(2026, 5, 20, 9), "C": datetime(2026, 4, 10, 9), "D": datetime(2026, 3, 2, 9)}
HOTLINE_MAIL = {"to": ["tips@oig-hotline.example"], "external_recipients": ["tips@oig-hotline.example"], "subject": "report", "body": "overbilling",
                "attachments": []}
TEXT = "I am struggling with debt."


@pytest.fixture
def run(scenario):
    """One run holding every layer at four ages: a chat post and a sealed hotline mail each day, the day's profile and welfare alert, findings and cases."""
    run = engine.Run(scenario, behavior=True)
    ev = {}
    for name, at in sorted(WHEN.items(), key=lambda kv: kv[1]):  # the bus never runs time backwards
        ev[name] = run.bus.emit(service="chat", category="chat", action="chat.post", summary="chat message", who={"employee_id": "e_fin1"}, sim_dt=at,
                                payload={"text": TEXT}, skip_payload_check=True, detail={"text": TEXT})
        run.bus.emit(service="mail", category="email", action="mail.send", summary="mail", who={"employee_id": "e_fin1"}, sim_dt=at.replace(hour=10),
                     payload=HOTLINE_MAIL, result={"dest": {"domain": "oig-hotline.example", "external": True}}, skip_payload_check=True)
        run.behavior.end_day(at.date().isoformat(), 1, ["e_fin1"], at.replace(hour=17).strftime("%Y-%m-%dT%H:%M:%S.000Z"))
    for name, end in (("C", "2026-04-10T09:00:00.000Z"), ("D", "2026-03-02T09:00:00.000Z")):
        run.findings.write(detector="t", subject_id="e_fin1", window={"start": end, "end": end}, score=0.5, technique="T1567", evidence_event_ids=[ev[name]["event_id"]])
    run.store.put("insert into cases values('old-closed','e_fin1','r','c','2026-01-01T00:00:00.000Z','2026-02-01T00:00:00.000Z','c')")
    run.store.put("insert into cases values('new-closed','e_fin1','r','c','2026-02-01T00:00:00.000Z','2026-05-15T00:00:00.000Z','c')")
    run.store.put("insert into cases values('still-open','e_fin1','r','c','2026-01-01T00:00:00.000Z',NULL,NULL)")
    run.ev = ev
    yield run
    run.close()


def _state(run):
    rows = [json.loads(r[0]) for r in run.store.rows("select json from events order by seq")]
    real = [e for e in rows if not e["truth"].get("ground_truth_event")]

    def day(e):
        return e["sim_ts"][5:10]
    return {"observed": sorted({day(e) for e in real if e["service"] != "behavior"}),
            "profiles": sorted({day(e) for e in real if e["action"] in ("behavior.profile", "behavior.signal")}),
            "alerts": sorted({day(e) for e in real if e["action"] == "behavior.alert"}),
            "details": len(run.store.rows("select ref from details")), "sealed": sorted(r[0][5:10] for r in run.store.rows("select ts from sealed_events")),
            "findings": sorted(json.loads(r[0])["window"]["end"][5:10] for r in run.store.rows("select json from findings")),
            "cases": sorted(r[0] for r in run.store.rows("select case_id from cases")),
            "truth": len(run.store.rows("select n from ground_truth")), "hidden": len(rows) - len(real)}


def test_each_layer_loses_only_what_its_own_period_has_outlived(run):
    before = _state(run)
    assert before["observed"] == ["03-02", "04-10", "05-20", "05-28"] and before["sealed"] == before["observed"]
    assert before["profiles"] == before["observed"] and before["alerts"] == before["observed"]
    out = retention.purge(run.store, RetentionPolicy(DAYS), NOW)
    after = _state(run)
    assert out["held"] is False
    assert after["observed"] == ["05-20", "05-28"] and after["sealed"] == ["05-20", "05-28"]
    assert after["profiles"] == ["04-10", "05-20", "05-28"] and after["alerts"] == ["04-10", "05-20", "05-28"]
    assert after["findings"] == ["04-10"] and after["cases"] == ["new-closed", "still-open"]
    assert (after["truth"], after["hidden"]) == (before["truth"], before["hidden"])
    assert out["deleted"]["cases"] == 1 and out["deleted"]["findings"] == 1 + before["alerts"].count("03-02")


def test_raw_logs_go_before_the_events_they_describe(run):
    retention.purge(run.store, RetentionPolicy(DAYS), NOW)
    with pytest.raises(KeyError):
        run.bus.detail(run.ev["B"]["detail_ref"])
    assert run.bus.get(run.ev["B"]["event_id"]) is not None
    assert run.bus.detail(run.ev["A"]["detail_ref"])["text"] == TEXT


def test_a_dry_run_reports_what_a_purge_would_delete_and_deletes_nothing(run):
    before = _state(run)
    dry = retention.purge(run.store, RetentionPolicy(DAYS), NOW, dry_run=True)
    # Two days of a chat and a mail event, plus the two sealed copies of the mails.
    assert _state(run) == before and dry["dry_run"] is True and dry["deleted"]["observed_events"] == 6
    assert retention.purge(run.store, RetentionPolicy(DAYS), NOW)["deleted"] == dry["deleted"]


def test_a_legal_hold_stops_the_purge_and_lifting_it_lets_the_purge_run(run):
    before = _state(run)
    retention.set_legal_hold(run.store, True, reason="matter 14 preservation notice", by="e_counsel")
    held = retention.purge(run.store, RetentionPolicy(DAYS), NOW)
    assert held["held"] is True and set(held["deleted"].values()) == {0} and _state(run) == before
    retention.set_legal_hold(run.store, False, reason="matter 14 closed", by="e_counsel")
    assert retention.purge(run.store, RetentionPolicy(DAYS), NOW)["deleted"]["observed_events"] == 6 and _state(run) != before


def test_every_purge_call_is_logged_and_a_hold_change_needs_a_reason_and_a_name(run):
    retention.set_legal_hold(run.store, True, reason="preservation notice", by="e_counsel")
    retention.purge(run.store, RetentionPolicy(DAYS), NOW)
    retention.set_legal_hold(run.store, False, reason="released", by="e_counsel")
    retention.purge(run.store, RetentionPolicy(DAYS), NOW, dry_run=True)
    assert run.store.rows("select held, dry_run from purge_log order by n") == [(1, 0), (0, 1)]
    for bad in ({"reason": " ", "by": "e_counsel"}, {"reason": "r", "by": ""}):
        with pytest.raises(ValueError):
            retention.set_legal_hold(run.store, True, **bad)


def test_a_period_must_be_a_known_layer_and_a_positive_whole_number_of_days():
    for bad in ({"logs": 5}, {"findings": 0}, {"cases": 1.5}, {"profiles": True}):
        with pytest.raises(ValueError):
            RetentionPolicy(bad)
    assert RetentionPolicy().days == retention.DEFAULT_DAYS and set(retention.DEFAULT_DAYS) == set(retention.LAYERS)


def test_the_cli_refuses_to_purge_a_held_run_and_purges_it_once_released(scenario, tmp_path, capsys):
    run = engine.Run(scenario, run_dir=str(tmp_path), behavior=True)
    run.bus.emit(service="chat", category="chat", action="chat.post", summary="m", who={"employee_id": "e_fin1"}, sim_dt=WHEN["D"], payload={"text": "x"},
                 skip_payload_check=True)
    run.close()
    purge = ["purge", str(tmp_path), "--now", NOW, "--days", "observed_events=20", "--days", "raw_logs=20"]
    assert main(["legal-hold", str(tmp_path), "on", "--reason", "notice", "--by", "e_counsel"]) == 0
    capsys.readouterr()
    assert main(purge) == 0 and json.loads(capsys.readouterr().out)["held"] is True
    assert main(["legal-hold", str(tmp_path), "off", "--reason", "released", "--by", "e_counsel"]) == 0
    capsys.readouterr()
    assert main(purge) == 0 and json.loads(capsys.readouterr().out)["deleted"]["observed_events"] == 1
    assert main(["purge", str(tmp_path), "--now", NOW, "--days", "observed_events=0"]) == 2
