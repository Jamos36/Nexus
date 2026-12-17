"""Intent: SCR-15 part ui-run-view, end to end in a real Chrome (done checks 7-11): the Runs screen starts a run and fills one lane per agent, marks attack steps,
pauses, accepts a slider change only while paused, stops on command; a finished run replays with scrubbing, filters, transcript and CSV; alerts show on Behavior
and as lane badges; every screen works with the network cut. The Ops style (SCR-40) carries the banner and a marking on each item, dark only.
Needs playwright and an installed Chrome; skipped otherwise. Marked `ui`."""
import json
import sqlite3
import time

import pytest

pytest.importorskip("playwright.sync_api")
from playwright.sync_api import sync_playwright  # noqa: E402

from runs_support import ATTACKER, analytics_scenario, saved_run_with_alerts, start_run, start_server, stop_server, wait_for  # noqa: E402

pytestmark = pytest.mark.ui
SCREENS = ["workplace", "org", "roles", "people", "normalweeks", "attackers", "ttp", "runs", "behavior"]


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("runs-e2e")
    srv, port, call, path = start_server(tmp, analytics_scenario())
    saved = saved_run_with_alerts(path)
    st, r = start_run(call, days=1, spend_cap_usd=50)
    assert st == 200, r
    done = wait_for(call, r["run_id"], ("stopped",))
    with sync_playwright() as p:
        try:
            browser = p.chromium.launch(channel="chrome")
        except Exception as e:  # no Chrome installed
            stop_server(srv)
            pytest.skip(f"no Chrome: {e}")
        yield {"browser": browser, "base": f"http://127.0.0.1:{port}", "call": call, "path": path, "saved": saved, "finished": done["run_id"]}
        browser.close()
    stop_server(srv)


@pytest.fixture
def page(world):
    pg = world["browser"].new_page(viewport={"width": 1500, "height": 1100})
    pg.errors = []
    pg.on("console", lambda m: pg.errors.append(m.text) if m.type == "error" else None)
    pg.on("pageerror", lambda e: pg.errors.append(str(e)))
    yield pg
    assert pg.errors == []
    pg.close()


def until(check, timeout=30):
    """Poll a condition from Python: the app's content-security policy forbids the string evaluation page.wait_for_function needs."""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if check():
            return
        time.sleep(0.1)
    raise AssertionError("condition never held")


def open_runs(page, world):
    page.goto(world["base"] + "/#runs")
    page.wait_for_selector("#new-run")


def start_in_browser(page, world, days, cap="50"):
    open_runs(page, world)
    page.fill("#run-days", str(days))
    page.fill("#run-cap", cap)
    page.click("#start-run")
    page.wait_for_selector("#lanes .lane[data-agent]")


def status(page):
    return page.get_attribute("#run-status", "data-status")


def event_total(page):
    return int(page.inner_text("#t-events b"))


def stop_if_running(page, world):
    if status(page) in ("running", "paused"):
        page.click("#stop")
    until(lambda: status(page) == 'stopped', 120)


def test_a_one_day_run_fills_the_lanes_and_marks_attack_steps(page, world):
    open_runs(page, world)
    page.fill("#run-days", "1")
    page.click("#start-run")  # no cap yet
    assert "spend cap" in page.inner_text("#run-error")
    page.fill("#run-cap", "50")
    page.click("#start-run")
    page.wait_for_selector("#lanes .lane[data-agent]")
    until(lambda: status(page) == 'stopped', 180)
    lanes = page.query_selector_all("#lanes .lane[data-agent]")
    assert [l.get_attribute("data-agent") for l in lanes] == ["e_pm", "e_eng1", "e_fin1", "e_con1", "e_it1"]
    for lane in lanes:  # cells are added in event order, which is simulated-time order
        lefts = [float(c.evaluate("e => e.style.left").rstrip("%")) for c in lane.query_selector_all(".cell")]
        assert lefts == sorted(lefts) and lefts
    atk = page.query_selector_all(f"#lanes .lane[data-agent={ATTACKER}] .mk.attack")
    assert [(a.get_attribute("data-step"), [c.inner_text() for c in a.query_selector_all(".chip")]) for a in atk] == [("1", ["T1005"]), ("2", ["T1213", "AML.T0051"])]
    assert page.get_attribute(f"#lanes .lane[data-agent={ATTACKER}] .mk.attack .chip.atlas", "data-technique") == "AML.T0051"
    assert "2 seen" in page.inner_text("#t-trace") and "stopped: last_workday" in page.inner_text("#run-status").lower()
    page.click("#back")
    page.wait_for_selector("#run-list tr[data-run]")
    assert page.is_enabled("#start-run")


def test_a_second_run_cannot_start_while_one_is_running(page, world):
    start_in_browser(page, world, 2)
    page.click("#back")
    page.wait_for_selector("#run-list tr[data-run]")
    assert page.is_disabled("#start-run") and "stop it to start another" in page.inner_text("#new-run")
    page.click("tr[data-run] .open-run")
    page.wait_for_selector("#stop")
    stop_if_running(page, world)


def test_pause_resume_and_stop_hold(page, world):
    start_in_browser(page, world, 2)
    until(lambda: event_total(page) > 20)
    page.click("#pause")
    until(lambda: status(page) == 'paused', 60)
    n = event_total(page)
    page.wait_for_timeout(2500)
    assert status(page) == "paused" and event_total(page) == n
    page.click("#resume")
    until(lambda: event_total(page) > n, 60)
    page.click("#pause")
    until(lambda: status(page) == 'paused', 60)
    page.click("#stop")
    until(lambda: status(page) == 'stopped', 60)
    assert "user_stop" in page.inner_text("#run-status").lower()
    n = event_total(page)
    page.wait_for_timeout(2000)
    assert event_total(page) == n and page.query_selector("#pause") is None


def test_a_slider_changed_while_paused_is_logged_on_the_timeline(page, world):
    start_in_browser(page, world, 2)
    page.wait_for_selector("#edit-panel")
    assert page.is_disabled("#apply-edit") and page.is_disabled("input[data-stressor=debt]")  # a running run takes no change
    page.click("#pause")
    until(lambda: status(page) == 'paused', 60)
    until(lambda: page.is_enabled('#apply-edit'))
    agent = page.input_value("#edit-agent")
    page.select_option("#edit-notice", "unaware")
    page.eval_on_selector("input[data-stressor=debt]", "(e) => { e.value = 80; e.dispatchEvent(new Event('input')); }")
    page.click("#apply-edit")
    until(lambda: 'patch 1' in page.inner_text('#edit-msg'))
    page.wait_for_selector("#lanes [data-patch]")
    page.wait_for_selector(f"#lanes .lane[data-agent={agent}] .mk.stress.edit[data-stressor=debt]")
    assert page.inner_text("#t-edits b") == "1"
    page.wait_for_timeout(2500)  # a poll redraws the panel; the confirmation must survive it
    assert "patch 1" in page.inner_text("#edit-msg")
    n = event_total(page)
    page.click("#resume")
    until(lambda: event_total(page) > n + 5, 60)  # the run goes on under the edit
    runs = world["call"]("GET", "/api/runs")[1]["runs"]
    live = next(r for r in runs if r["status"] in ("running", "paused"))
    got = world["call"]("GET", f"/api/runs/{live['run_id']}/events")[1]["events"]
    edit = [e for e in got if e["kind"] == "stressor" and e["src"] == "paused_edit" and e["skind"] == "debt" and e["who"] == agent]
    assert edit and edit[0]["lvl"] == 80  # the level the slider showed is the level the run applied
    assert world["call"]("GET", f"/api/runs/{live['run_id']}")[1]["monitoring_notice"] == "unaware"  # the workplace change took effect too
    ids = [r.get_attribute("data-event") for r in page.query_selector_all("#events tr.ev")]
    assert len(ids) == len(set(ids))  # polling after the resume added no row twice
    page.click("#pause")
    until(lambda: status(page) == 'paused', 60)
    page.click("#stop")
    until(lambda: status(page) == 'stopped', 60)


def test_the_new_run_form_quotes_the_saved_scenario_and_a_stale_form_is_refused(page, world):
    call = world["call"]
    open_runs(page, world)
    assert page.input_value("#run-limit") == "3600" and page.input_value("#run-model-key")
    assert page.query_selector("#run-attack-day") is not None  # the one scripted profile has saved steps to move
    assert "offline stand-ins" in page.inner_text("#model-notice")
    page.fill("#run-model-key", "anthropic:claude-sonnet-5-5")  # editing a tier to a paid model changes what the form says will happen
    assert "Paid calls" in page.inner_text("#model-notice")
    page.fill("#run-model-key", "ollama:llama3")
    assert "No paid calls" in page.inner_text("#model-notice") and "offline stand-ins" not in page.inner_text("#model-notice")
    page.fill("#run-model-key", "mock:key")
    before = len(call("GET", "/api/runs")[1]["runs"])
    sc = call("GET", "/api/scenario")[1]["scenario"]
    original = json.dumps(sc)
    sc["run"]["models"]["tiers"]["key"] = "mock:changed-elsewhere"
    try:
        assert call("PUT", "/api/scenario", {"scenario": sc})[0] == 200
        page.fill("#run-cap", "50")
        page.click("#start-run")
        until(lambda: "saved again" in page.inner_text("#run-error"))
        assert len(call("GET", "/api/runs")[1]["runs"]) == before
        page.errors[:] = [e for e in page.errors if "409" not in e]  # the browser logs the refusal this test provokes
    finally:
        call("PUT", "/api/scenario", {"scenario": json.loads(original)})


def test_a_finished_run_replays_with_scrubbing_filters_transcript_and_csv(page, world):
    open_runs(page, world)
    page.click(f"tr[data-run='{world['finished']}'] .open-run")
    page.wait_for_selector("#events tr.ev")
    total = int(page.inner_text("#row-count").split()[0])
    assert page.query_selector("#pause") is None and page.inner_text("#run-status").lower().startswith("stopped")
    page.eval_on_selector("#scrub-range", "(e) => { e.value = 400; e.dispatchEvent(new Event('input')); }")
    part = int(page.inner_text("#row-count").split()[0])
    assert 0 < part < total and page.inner_text("#scrub-label").startswith("day 1 ")
    page.eval_on_selector("#scrub-range", "(e) => { e.value = 1000; e.dispatchEvent(new Event('input')); }")
    assert int(page.inner_text("#row-count").split()[0]) == total
    page.select_option("#f-who", ATTACKER)
    assert {r.inner_text() for r in page.query_selector_all("#events tr.ev td:nth-child(2)")} == {"Raj Patel"}
    page.select_option("#f-tech", "AML.T0051")
    assert page.inner_text("#row-count").split()[0] == "1"
    href = page.get_attribute("#export", "href")
    assert f"who={ATTACKER}" in href and "tech=AML.T0051" in href
    csv = page.request.get(world["base"] + href).text().strip().split("\n")
    assert len(csv) == 2 and "chat.post" in csv[1]
    page.select_option("#f-tech", "")
    page.select_option("#f-who", "e_eng1")
    page.click("#events tr.ev[data-kind=file]")
    page.wait_for_selector("#transcript .tstep.current")
    assert "files.read" in page.inner_text("#transcript .tstep.current") and "tokens" in page.inner_text("#transcript .tstep.current")


def test_chat_search_print_and_draft_events_can_be_filtered_and_opened(page, world):
    open_runs(page, world)
    page.click(f"tr[data-run='{world['finished']}'] .open-run")
    page.wait_for_selector("#events tr.ev")
    api = world["call"]("GET", f"/api/runs/{world['finished']}/events")[1]["events"]
    for kind in ("chat", "search", "print", "draft"):
        want = sum(1 for e in api if e["kind"] == kind)
        assert want > 0 and page.inner_text(f"button.kind[data-kind={kind}] .n") == str(want)
    for k in page.eval_on_selector_all("button.kind", "els => els.map(e => e.dataset.kind)"):
        if k != "draft" and page.get_attribute(f"button.kind[data-kind={k}]", "aria-pressed") == "true":
            page.click(f"button.kind[data-kind={k}]")
    until(lambda: {r.get_attribute('data-kind') for r in page.query_selector_all('#events tr.ev')} == {'draft'})
    assert page.inner_text("#row-count").split()[0] == str(sum(1 for e in api if e["kind"] == "draft"))
    page.click("#events tr.ev >> nth=0")
    page.wait_for_selector("#typed .typed")
    first = page.get_attribute("#events tr.ev >> nth=0", "data-event")
    typed = world["call"]("GET", f"/api/runs/{world['finished']}/event?id={first}")[1]["typed"]
    shown = page.query_selector_all("#typed .typed")
    assert [t.get_attribute("data-outcome") for t in shown] == [t["outcome"] for t in typed]  # the screen says what the run recorded
    for t, el in zip(typed, shown):
        assert el.query_selector(".chip").inner_text() == f"{t['surface']}: {t['outcome']}"
        assert (t["text_deleted"] is None) == (el.query_selector(".deleted") is None)
        if t["text_deleted"]:
            assert t["text_deleted"] in el.query_selector(".deleted").inner_text()
        if t["outcome"] == "abandoned":
            assert "sent" not in el.query_selector(".chip").inner_text()


def test_an_alert_shows_on_behavior_and_as_a_lane_badge_and_opens_its_evidence(page, world):
    saved = world["saved"]
    page.goto(world["base"] + "/#behavior")
    page.wait_for_selector("#b-run")
    page.select_option("#b-run", saved["run_id"])
    page.wait_for_selector("#alerts tr[data-alert]")
    rows = page.query_selector_all("#alerts tr[data-alert]")
    assert [r.query_selector("td:nth-child(5)").inner_text() for r in rows] == ["W1", "distress-and-concerning-behavior"]  # critical sorts first
    assert page.inner_text("#agents tr[data-agent=e_eng1] [data-open-alerts]") == "2 (2)"
    assert page.inner_text("#agents tr[data-agent=e_pm] [data-open-alerts]") == "0 (0)"
    r1 = page.query_selector("#alerts tr[data-alert]:has-text('Distress and concerning')").get_attribute("data-alert")
    page.click(f"button.show-evidence[data-alert='{r1}']")
    page.wait_for_selector(f"#ev-{r1} [data-evidence]")
    assert [e.get_attribute("data-evidence") for e in page.query_selector_all(f"#ev-{r1} [data-evidence]")] == [e["event_id"] for e in saved["evidence"]]
    w1 = page.query_selector("#alerts tr[data-alert]:has-text('self-harm')").get_attribute("data-alert")  # welfare evidence waits for a second click
    page.click(f"button.show-evidence[data-alert='{w1}']")
    assert "simulated" in page.inner_text(f"#ev-{w1}") and page.query_selector(f"#ev-{w1} [data-evidence]") is None
    page.click(f"#ev-{w1} button")
    page.wait_for_selector(f"#ev-{w1} [data-evidence]")
    page.click(f"input[data-review='{r1}']")
    page.select_option("#a-sev", "critical")  # a filter change redraws the list; open evidence and the welfare confirmation stay as they were
    page.select_option("#a-sev", "")
    page.wait_for_selector(f"#ev-{w1} [data-evidence]")
    assert not page.is_hidden(f"#ev-{r1}") and page.query_selector(f"#ev-{w1} button") is None
    page.reload()
    page.wait_for_selector("#b-run")
    page.select_option("#b-run", saved["run_id"])
    page.wait_for_selector(f"input[data-review='{r1}']:checked")
    assert page.inner_text("#agents tr[data-agent=e_eng1] [data-open-alerts]") == "2 (1)"
    page.select_option("#a-sev", "critical")
    until(lambda: len(page.query_selector_all("#alerts tr[data-alert]")) == 1)
    page.click("nav a[data-screen=runs]")
    page.wait_for_selector("#run-list tr[data-run]")
    page.click(f"tr[data-run='{saved['run_id']}'] .open-run")
    page.wait_for_selector("#lanes .lane[data-agent=e_eng1] .badge")
    assert page.get_attribute("#lanes .lane[data-agent=e_eng1] .badge", "data-alerts") == "2"
    assert page.query_selector("#lanes .lane[data-agent=e_pm] .badge") is None
    assert len(page.query_selector_all("#lanes .lane[data-agent=e_eng1] .mk.alert")) == 2
    page.click("#lanes .lane[data-agent=e_eng1] .mk.alert >> nth=0")
    page.wait_for_selector("#drawer:not([hidden]) pre")
    assert "rule_id" in page.inner_text("#drawer")
    page.click("#lanes .lane[data-agent=e_eng1] .badge")  # the badge goes to that run's alerts for that agent
    page.wait_for_selector("#b-run")
    until(lambda: page.input_value("#b-run") == saved["run_id"] and page.input_value("#a-who") == "e_eng1")
    assert len(page.query_selector_all("#alerts tr[data-alert]")) == 2


def test_a_form_run_with_a_chosen_attack_day_and_analytics_raises_alerts_the_browser_shows(page, world):
    open_runs(page, world)
    assert "saved steps start on day 1" in page.inner_text("#attack-day-box").lower()
    page.fill("#run-days", "2")
    page.fill("#run-cap", "50")
    page.fill("#run-attack-day", "2")
    page.check("#run-behavior")
    page.click("#start-run")
    page.wait_for_selector("#lanes .lane[data-agent]")
    rid = page.inner_text("#controls .mono")
    until(lambda: status(page) == "stopped", 300)
    trace = world["call"]("GET", f"/api/runs/{rid}/trace")[1]
    assert [p["day"] for p in trace["planned"]] == [2, 2] and {s["ts"][:10] for s in trace["seen"]} == {"2026-03-03"}  # the steps ran on the chosen day
    page.click("nav a[data-screen=behavior]")
    page.wait_for_selector("#b-run")
    page.select_option("#b-run", rid)
    page.wait_for_selector("#alerts tr[data-alert]")
    api = world["call"]("GET", f"/api/runs/{rid}/behavior")[1]["alerts"]
    assert {"R1", "R3", "W3"} <= {a["rule_id"] for a in api}  # the analytics raised them during the run
    assert {r.get_attribute("data-alert") for r in page.query_selector_all("#alerts tr[data-alert]")} == {a["id"] for a in api}


def test_a_goal_driven_run_shows_its_real_actions_and_a_detector_match_in_the_browser(page, world):
    call = world["call"]
    sc = call("GET", "/api/scenario")[1]["scenario"]
    original = json.dumps(sc)
    sc["attackers"] = [{"employee": "e_fin1", "mode": "goal", "motive": "copy design files", "window": "work hours", "source": "test", "allowed_techniques": ["T1005"]}]
    try:
        assert call("PUT", "/api/scenario", {"scenario": sc})[0] == 200
        open_runs(page, world)
        page.fill("#run-days", "1")
        page.fill("#run-cap", "50")
        page.click("#start-run")
        page.wait_for_selector("#lanes .lane[data-agent]")
        rid = page.inner_text("#controls .mono")
        found = {}

        def first_read():
            for x in call("GET", f"/api/runs/{rid}/trace")[1]["seen"]:
                if x["action"] == "files.read":
                    found.update(x)
            return bool(found)
        until(first_read, 120)
        assert status(page) == "running"  # the finding arrives while the run is live, after the row is on screen
        db = sqlite3.connect(world["path"].with_name(world["path"].name + ".runs") / rid / "run.db", timeout=30)
        try:  # stands in for a detector's finding (readback of the findings table; the run's own detectors raise none on this scenario)
            f = {"finding_id": "f-1", "schema": "finding/v1.1", "run_id": rid, "detector": "rule-x", "subject_id": "e_fin1", "window": {"start": found["ts"], "end": found["ts"]},
                 "score": 0.8, "technique": "T1005", "indicator": None, "evidence_event_ids": [found["event_id"]]}
            db.execute("insert into findings values(?,?)", ("f-1", json.dumps(f)))
            db.commit()
        finally:
            db.close()
        until(lambda: "T1005" in page.eval_on_selector_all("#f-tech option", "els => els.map(e => e.value)"), 30)  # the live filter list picks it up without a reload
        page.select_option("#f-tech", "T1005")
        assert page.inner_text("#row-count").split()[0] == "1"
        assert "tech=T1005" in page.get_attribute("#export", "href")
        assert "T1005" in page.inner_text("#events tr.ev >> nth=0 >> td:nth-child(7)")
        csv = page.request.get(world["base"] + page.get_attribute("#export", "href")).text().strip().split(chr(10))
        assert len(csv) == 2 and "files.read" in csv[1] and "T1005" in csv[1]
        until(lambda: status(page) == "stopped", 180)
        page.click("#events tr.ev >> nth=0")
        page.wait_for_selector("#drawer:not([hidden]) table")
        assert "goal-driven action" in page.inner_text("#drawer") and "T1005" in page.inner_text("#drawer")
        assert "1 detected" in page.inner_text("#t-trace")
    finally:
        call("PUT", "/api/scenario", {"scenario": json.loads(original)})


def test_evidence_opened_on_one_run_stays_closed_and_unconfirmed_on_another_run_with_the_same_alert_ids(page, world):
    a = world["saved"]
    b = saved_run_with_alerts(world["path"], run_id="run-20261201-000000-bbbb")
    page.goto(world["base"] + "/#behavior")
    page.wait_for_selector("#b-run")
    page.select_option("#b-run", a["run_id"])
    page.wait_for_selector("#alerts tr[data-alert]")
    w1 = page.query_selector("#alerts tr[data-alert]:has-text('self-harm')").get_attribute("data-alert")
    page.click(f"button.show-evidence[data-alert='{w1}']")
    page.click(f"#ev-{w1} button")
    page.wait_for_selector(f"#ev-{w1} [data-evidence]")
    page.select_option("#b-run", b["run_id"])
    page.wait_for_selector(f"button.show-evidence[data-alert='{w1}']")
    assert page.get_attribute(f"#ev-{w1}", "hidden") is not None  # run B's alert starts closed, though run A's alert has the same id
    page.click(f"button.show-evidence[data-alert='{w1}']")
    assert "simulated" in page.inner_text(f"#ev-{w1}") and page.query_selector(f"#ev-{w1} [data-evidence]") is None  # and still asks for the second click


def test_run_screens_carry_the_banner_and_item_markings(page, world):
    page.emulate_media(color_scheme="light")
    open_runs(page, world)
    page.wait_for_selector("#run-list tr[data-run]")
    assert page.inner_text("#banner-top").startswith("CUI//SP-EXPT/SP-PRVCY/SP-SSEL") and page.inner_text("#banner-bottom").startswith("CUI//SP-EXPT/SP-PRVCY/SP-SSEL")
    assert page.inner_text("#run-list tr[data-run] .mark") == "CUI//SP-EXPT/SP-PRVCY/SP-SSEL"
    page.click(f"tr[data-run='{world['finished']}'] .open-run")
    page.wait_for_selector("#events tr.ev")
    page.fill("#f-q", "bid-strategy")
    marks = {r.inner_text() for r in page.query_selector_all("#events tr.ev td:nth-child(5) .mark")}
    assert marks == {"CUI//SP-SSEL"}
    page.fill("#f-q", "")
    marks = {r.inner_text() for r in page.query_selector_all("#events tr.ev td:nth-child(5) .mark")}
    assert "U" in marks and any(m.startswith("CUI") for m in marks)
    assert page.evaluate("getComputedStyle(document.body).backgroundColor") == "rgb(10, 15, 26)"  # dark only, even when the computer asks for light
    page.click("nav a[data-screen=behavior]")
    page.wait_for_selector("#b-run")
    page.select_option("#b-run", world["saved"]["run_id"])
    page.wait_for_selector("#alerts tr[data-alert]")
    assert {m.inner_text() for m in page.query_selector_all("#alerts tr[data-alert] .mark")} == {"CUI//SP-PRVCY"}
    assert page.inner_text("#banner-top").startswith("CUI//SP-EXPT")


def test_a_replay_keeps_the_marking_it_ran_under_when_the_scenario_is_edited_later(page, world):
    call = world["call"]
    original = call("GET", "/api/scenario")[1]
    edited = {**original["scenario"]}
    edited["environment"] = {**edited["environment"], "shares": [{**sh, "tags": [t for t in sh.get("tags", []) if t not in ("ITAR", "EXPORT", "source-selection")]} for sh in edited["environment"]["shares"]]}
    try:
        st, saved = call("PUT", "/api/scenario", {"scenario": edited, "base_hash": original["hash"]})
        assert st == 200, saved
        open_runs(page, world)
        page.wait_for_selector("#run-list tr[data-run]")
        assert page.inner_text("#banner-top").startswith("CUI//SP-PRVCY // SYNTHETIC")  # the editable scenario no longer holds the controlled shares
        assert page.inner_text(f"tr[data-run='{world['finished']}'] .mark") == "CUI//SP-EXPT/SP-PRVCY/SP-SSEL"
        page.click(f"tr[data-run='{world['finished']}'] .open-run")
        page.wait_for_selector("#events tr.ev")
        assert page.inner_text("#banner-top").startswith("CUI//SP-EXPT/SP-PRVCY/SP-SSEL")
        assert page.inner_text("#controls .mark") == "CUI//SP-EXPT/SP-PRVCY/SP-SSEL"
    finally:
        now = call("GET", "/api/scenario")[1]
        call("PUT", "/api/scenario", {"scenario": original["scenario"], "base_hash": now["hash"]})


def test_every_screen_loads_with_the_network_cut(page, world):
    outside = []

    def gate(route):
        if route.request.url.startswith(world["base"]):
            route.continue_()
        else:
            outside.append(route.request.url)
            route.abort()

    page.route("**/*", gate)
    page.goto(world["base"] + "/")
    page.wait_for_selector("h2")
    for screen in SCREENS:
        page.click(f"nav a[data-screen={screen}]")
        page.wait_for_selector("main h2")
        assert page.inner_text("main h2").strip().lower().startswith({"org": "org chart", "ttp": "ttp library", "normalweeks": "normal weeks"}.get(screen, screen))
        if screen == "runs":
            page.wait_for_selector("#run-list tr[data-run]")
        if screen == "behavior":
            page.wait_for_selector("#agents")
    assert outside == []
