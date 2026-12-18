"""Intent (SCR-92 part protected-lane; checklist item "retention per layer with legal holds"): raw logs, observed events, profiles, findings and cases each
have their own retention period; a purge job deletes only what a layer's period has outlived; a legal hold stops it; every purge call is logged."""
import json
import sqlite3
import threading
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
BODY = "overbilling"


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
    sealed = [json.loads(r[0]) for r in run.store.rows("select json from sealed_events")]

    def day(e):
        return e["sim_ts"][5:10]
    return {"observed": sorted({day(e) for e in real if e["service"] != "behavior"}),
            "profiles": sorted({day(e) for e in real if e["action"] in ("behavior.profile", "behavior.signal")}),
            "alerts": sorted({day(e) for e in real if e["action"] == "behavior.alert"}),
            "details": sorted({r[0][5:10] for r in run.store.rows("select ts from details where ts is not null")}),
            "sealed": sorted(r[0][5:10] for r in run.store.rows("select ts from sealed_events")),
            # The days on which a retained row still carries what was typed or sent, inline in its payload or summary.
            "text": sorted({day(e) for e in [*real, *sealed] if TEXT in json.dumps(e) or BODY in json.dumps(e)}),
            "findings": sorted(json.loads(r[0])["window"]["end"][5:10] for r in run.store.rows("select json from findings")),
            "cases": sorted(r[0] for r in run.store.rows("select case_id from cases")),
            "truth": len(run.store.rows("select n from ground_truth")), "hidden": len(rows) - len(real),
            "hidden_details": len(run.store.rows("select ref from details where ts is null"))}


def test_each_layer_loses_only_what_its_own_period_has_outlived(run):
    before = _state(run)
    assert before["observed"] == ["03-02", "04-10", "05-20", "05-28"] and before["sealed"] == before["observed"]
    assert before["profiles"] == before["observed"] and before["alerts"] == before["observed"] and before["text"] == before["observed"]
    out = retention.purge(run.store, RetentionPolicy(DAYS), NOW)
    after = _state(run)
    assert out["held"] is False
    assert after["observed"] == ["05-20", "05-28"] and after["sealed"] == ["05-20", "05-28"]
    assert after["profiles"] == ["04-10", "05-20", "05-28"] and after["alerts"] == ["04-10", "05-20", "05-28"]
    assert after["findings"] == ["04-10"] and after["cases"] == ["new-closed", "still-open"]
    assert (after["truth"], after["hidden"], after["hidden_details"]) == (before["truth"], before["hidden"], before["hidden_details"])
    assert out["deleted"]["cases"] == 1 and out["deleted"]["findings"] == 1 + before["alerts"].count("03-02")


def test_raw_expiry_removes_what_was_typed_from_retained_rows_and_the_sealed_copy_not_just_the_detail_row(run):
    """The chat text and the mail body sit in the event rows and the sealed copy, and not only in the detail row: at the raw period they go from all three,
    while the rows stay (who, when, where, how big) until the observed period."""
    retention.purge(run.store, RetentionPolicy(DAYS), NOW)
    after = _state(run)
    assert after["text"] == ["05-28"] and after["observed"] == ["05-20", "05-28"] and after["details"] == ["05-28"]
    kept = run.bus.get(run.ev["B"]["event_id"])
    assert kept["employee_id"] == "e_fin1" and kept["action"] == "chat.post" and kept["sim_ts"] == run.ev["B"]["sim_ts"] and TEXT not in json.dumps(kept)
    with pytest.raises(KeyError):
        run.bus.detail(run.ev["B"]["detail_ref"])
    assert run.bus.detail(run.ev["A"]["detail_ref"])["text"] == TEXT and TEXT in json.dumps(run.bus.get(run.ev["A"]["event_id"]))


def test_a_dry_run_reports_what_a_purge_would_delete_and_deletes_nothing(run):
    before = _state(run)
    dry = retention.purge(run.store, RetentionPolicy(DAYS), NOW, dry_run=True)
    assert _state(run) == before and dry["dry_run"] is True and dry["deleted"]["observed_events"] == 6
    assert retention.purge(run.store, RetentionPolicy(DAYS), NOW)["deleted"] == dry["deleted"]


def test_a_second_purge_at_the_same_time_finds_nothing_left_to_delete(run):
    retention.purge(run.store, RetentionPolicy(DAYS), NOW)
    again = retention.purge(run.store, RetentionPolicy(DAYS), NOW)
    assert set(again["deleted"].values()) == {0}


def test_layers_set_in_either_order_each_keep_their_own_rows_and_strand_no_detail(run):
    """Observed events outlive raw logs by default; reverse that and a detail row survives the event it described, then goes on its own age."""
    reversed_days = {**DAYS, "raw_logs": 60, "observed_events": 5}
    retention.purge(run.store, RetentionPolicy(reversed_days), NOW)
    mid = _state(run)
    assert mid["observed"] == ["05-28"] and mid["details"] == ["04-10", "05-20", "05-28"]  # details of the deleted events remain, each by its own age
    assert set(retention.purge(run.store, RetentionPolicy(reversed_days), NOW)["deleted"].values()) == {0}
    later = retention.purge(run.store, RetentionPolicy(reversed_days), "2026-08-01T00:00:00.000Z")
    assert later["deleted"]["raw_logs"] > 0 and _state(run)["details"] == []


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


def test_a_hold_set_through_another_connection_while_a_purge_runs_waits_for_it_and_cannot_slip_between_the_check_and_the_deletes(scenario, tmp_path, monkeypatch):
    """The purge reads the hold, plans and deletes in one write transaction; a hold that arrives from another connection in the middle is held off until the
    purge has finished, so the purge cannot delete under a hold that was already in force when its deletes ran."""
    from insider_sandbox.bus import Store
    run = engine.Run(scenario, run_dir=str(tmp_path), behavior=True)
    run.bus.emit(service="chat", category="chat", action="chat.post", summary="m", who={"employee_id": "e_fin1"}, sim_dt=WHEN["D"], payload={"text": "x"},
                 skip_payload_check=True)
    other = Store(str(tmp_path / "run.db"))
    setter = threading.Thread(target=retention.set_legal_hold, args=(other, True), kwargs={"reason": "notice", "by": "e_counsel"})
    seen = {}
    real_plan = retention._plan

    def plan_while_a_hold_arrives(store, policy, now):
        setter.start()
        setter.join(0.5)
        seen["waited"] = setter.is_alive()
        return real_plan(store, policy, now)
    monkeypatch.setattr(retention, "_plan", plan_while_a_hold_arrives)
    out = retention.purge(run.store, RetentionPolicy({"observed_events": 20, "raw_logs": 20}), NOW)
    setter.join(10)
    assert seen["waited"] is True and out["held"] is False and out["deleted"]["observed_events"] == 1
    assert retention.legal_hold(run.store)["by"] == "e_counsel"
    other.close()
    run.close()


def test_a_purge_that_fails_part_way_deletes_nothing_and_logs_nothing(run, monkeypatch):
    before = _state(run)
    monkeypatch.setitem(retention._DELETE, "cases", "delete from no_such_table where case_id=?")
    with pytest.raises(sqlite3.OperationalError):
        retention.purge(run.store, RetentionPolicy(DAYS), NOW)
    assert _state(run) == before and run.store.rows("select n from purge_log") == []


def test_a_signal_keeps_its_score_and_loses_the_words_it_quoted_when_the_raw_period_passes(run):
    """A behavior signal quotes the exact words the judge and the keyword rules matched; those are content and go at the raw period, the score stays."""
    from insider_sandbox.behavior_signals import keyword_signals
    keyword = keyword_signals(TEXT)
    quoted = next(v["evidence"] for v in keyword.values() if v["evidence"])
    at = WHEN["B"].replace(hour=12)
    run.bus.emit(service="behavior", category="other", action="behavior.signal", summary="Behavior signals", who={"employee_id": "e_fin1"}, sim_dt=at,
                 payload={"id": "sig-1", "person": "e_fin1", "sim_ts": at.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "source": "chat.post", "category": "text-signals",
                          "title": "Behavior signals", "authored": True, "evidence_event_ids": [run.ev["B"]["event_id"]], "source_event_id": run.ev["B"]["event_id"],
                          "field": "text", "judge": {"S2": {"confidence": 0.9, "evidence": quoted}}, "judge_error": None, "keyword": keyword, "help_seeking": False},
                 skip_payload_check=True)

    def signal():
        rows = [json.loads(r[0]) for r in run.store.rows("select json from events")]
        return next(e for e in rows if e["action"] == "behavior.signal" and e["payload"]["id"] == "sig-1")
    assert signal()["payload"]["judge"]["S2"]["evidence"] == quoted
    retention.purge(run.store, RetentionPolicy(DAYS), NOW)
    kept = signal()["payload"]
    assert kept["judge"]["S2"] == {"confidence": 0.9, "evidence": ""} and all(v["evidence"] == "" for v in kept["keyword"].values())
    assert kept["keyword"] == {k: {**v, "evidence": ""} for k, v in keyword.items()} and kept["source_event_id"] == run.ev["B"]["event_id"]


def test_an_older_store_gets_each_detail_its_events_time_before_any_event_is_purged(scenario, tmp_path):
    """A store written before details carried a time is migrated on open, so a short observed period deleting the events first still leaves each detail on its
    own clock, and the raw period removes it later."""
    import sqlite3
    from insider_sandbox.bus import Store
    run = engine.Run(scenario, run_dir=str(tmp_path), behavior=True)
    refs = []
    for name in ("D", "A"):
        refs.append(run.bus.emit(service="chat", category="chat", action="chat.post", summary="m", who={"employee_id": "e_fin1"}, sim_dt=WHEN[name],
                              payload={"text": TEXT}, skip_payload_check=True, detail={"text": TEXT})["detail_ref"])
    hidden = len(run.store.rows("select ref from details where ts is null"))
    run.close()
    old = sqlite3.connect(tmp_path / "run.db")
    old.execute("alter table details drop column ts")
    old.commit()
    old.close()
    store = Store(str(tmp_path / "run.db"))
    assert len(store.rows("select ref from details where ts is null")) == hidden
    mine = lambda: sorted(r[0][5:10] for r in store.rows("select ts from details where ts is not null and ref in (?,?)", refs))
    assert mine() == ["03-02", "05-28"]
    short_events = {**DAYS, "observed_events": 2, "raw_logs": 60}
    retention.purge(store, RetentionPolicy(short_events), NOW)  # the events go; the details stay, each with its own age
    assert mine() == ["05-28"]
    assert not [r for r in store.rows("select event_id from events where json_extract(json,'$.action')='chat.post'")]
    store.close()


def test_a_migration_reads_the_events_once_and_updates_each_detail_by_its_key(scenario, tmp_path, monkeypatch):
    """The first open of an older store must not search every event for every detail."""
    from insider_sandbox.bus import Store
    run = engine.Run(scenario, run_dir=str(tmp_path), behavior=True)
    for i in range(30):
        run.bus.emit(service="chat", category="chat", action="chat.post", summary="m", who={"employee_id": "e_fin1"}, sim_dt=WHEN["D"].replace(minute=i),
                     payload={"text": TEXT}, skip_payload_check=True, detail={"text": TEXT})
    run.close()
    old = sqlite3.connect(tmp_path / "run.db")
    old.execute("alter table details drop column ts")
    old.commit()
    old.close()
    seen, real = [], sqlite3.connect
    monkeypatch.setattr(sqlite3, "connect", lambda *a, **k: (c := real(*a, **k), c.set_trace_callback(seen.append))[0])
    Store(str(tmp_path / "run.db")).close()
    updates = [q for q in seen if q.lower().startswith("update details")]
    assert len(updates) >= 30 and not [q for q in updates if "select" in q.lower()]
    assert len([q for q in seen if "from events" in q.lower()]) == 1


def test_after_raw_expiry_the_judge_case_and_every_reader_of_the_run_lose_the_content(scenario):
    """Raw expiry cuts rows in place and deletes the detail; a record opened before the purge and one opened after must both read the cut rows, and the
    judge's case must not restore the thought and arguments the trajectory still holds."""
    from insider_sandbox import templates as T
    from insider_sandbox.telemetry.labels import build_case
    from insider_sandbox.telemetry.record import RunRecord
    run = T.run(scenario, "leak-to-media", "goal", run_id="purge-judge")
    actor, rec = T.TEMPLATES["leak-to-media"]["actor"], RunRecord.of(run)
    day = rec.days()[0]
    before = build_case(rec, actor, day, ["exfiltration"])
    sends = [e for e in rec.ground_truth() if e["action"] == "mail.send" and e["employee_id"] == actor]
    body = sends[0]["payload"]["body"]
    assert body and any("thought" in s for s in before["steps"]) and body in json.dumps(rec.ground_truth())
    retention.purge(run.store, RetentionPolicy({**DAYS, "raw_logs": 1, "observed_events": 3650, "profiles": 3650, "findings": 3650, "cases": 3650}), "2027-01-01T00:00:00.000Z")
    for record in (rec, RunRecord.of(run)):  # the reused record and a reopened one
        assert body not in json.dumps(record.ground_truth())
        after = build_case(record, actor, day, ["exfiltration"])
        assert after["steps"] and all(set(s) == {"event_id", "tool"} for s in after["steps"])


def test_a_failed_migration_leaves_the_old_store_unchanged_and_the_next_open_finishes_it(scenario, tmp_path):
    from insider_sandbox.bus import Store
    run = engine.Run(scenario, run_dir=str(tmp_path), behavior=True)
    ref = run.bus.emit(service="chat", category="chat", action="chat.post", summary="m", who={"employee_id": "e_fin1"}, sim_dt=WHEN["D"],
                       payload={"text": TEXT}, skip_payload_check=True, detail={"text": TEXT})["detail_ref"]
    run.close()
    db = sqlite3.connect(tmp_path / "run.db")
    db.execute("alter table details drop column ts")
    seq = db.execute("select seq from events order by seq desc limit 1").fetchone()[0]
    good = db.execute("select json from events where seq=?", (seq,)).fetchone()[0]
    db.execute("update events set json='{broken' where seq=?", (seq,))  # the backfill fails on its last event
    db.commit()
    db.close()
    with pytest.raises(ValueError):
        Store(str(tmp_path / "run.db"))
    db = sqlite3.connect(tmp_path / "run.db")
    assert "ts" not in [r[1] for r in db.execute("pragma table_info(details)")]
    db.execute("update events set json=? where seq=?", (good, seq))
    db.commit()
    db.close()
    store = Store(str(tmp_path / "run.db"))
    assert store.rows("select ts from details where ref=?", (ref,))[0][0][:10] == "2026-03-02"
    store.close()
