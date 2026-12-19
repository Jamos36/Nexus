"""Intent: SCR-15 part ui-editors, end to end in a real browser: the six editors change the scenario file, the TTP library feeds attacker profiles,
monitor_content and monitor_endpoint save, and the ops style shows a banner plus per-item markings (SCR-40).
Needs playwright and an installed Chrome; skipped otherwise. Marked `ui`."""
import shutil
import threading

import pytest

pytest.importorskip("playwright.sync_api")
from playwright.sync_api import sync_playwright  # noqa: E402

from conftest import EXAMPLE, FIXTURES  # noqa: E402
from insider_sandbox import scenario as S, workplace as W  # noqa: E402
from insider_sandbox.ui.server import serve  # noqa: E402

pytestmark = pytest.mark.ui


@pytest.fixture
def app(tmp_path):
    path = tmp_path / "scenario.yaml"
    shutil.copy(EXAMPLE, path)
    srv = serve(path, 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    with sync_playwright() as p:
        try:
            browser = p.chromium.launch(channel="chrome")
        except Exception as e:  # no Chrome installed
            pytest.skip(f"no Chrome: {e}")
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        errors = []
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(f"http://127.0.0.1:{srv.server_address[1]}/")
        page.wait_for_selector("h2")
        yield page, path, errors
        browser.close()
    srv.shutdown()
    srv.server_close()


def go(page, screen):
    page.click(f"nav a[data-screen={screen}]")
    page.wait_for_selector("main h2")


def save(page):
    page.click("#save")
    page.wait_for_selector("text=Saved version")


def test_banner_and_markings_on_every_screen(app):
    page, _, errors = app
    for screen in ["workplace", "org", "roles", "people", "attackers", "ttp"]:
        go(page, screen)
        assert page.inner_text("#banner-top").startswith("CUI//SP-EXPT/SP-PRVCY/SP-SSEL")
        assert page.inner_text("#banner-bottom").startswith("CUI//SP-EXPT/SP-PRVCY/SP-SSEL")
    go(page, "people")
    assert "CUI//SP-PRVCY" in page.inner_text("main")
    go(page, "workplace")
    assert "CUI//SP-EXPT" in page.inner_text("main")  # the ITAR share's own marking
    assert errors == []


def test_monitoring_toggles_default_on_and_save_when_turned_off(app):
    page, path, _ = app
    boxes = page.locator("label.check", has_text="monitor_")
    assert boxes.count() == 2 and all(boxes.nth(i).locator("input").is_checked() for i in range(2))
    boxes.nth(0).locator("input").uncheck()
    boxes.nth(1).locator("input").uncheck()
    save(page)
    assert W.monitoring(S.load(path)) == {"monitor_content": False, "monitor_endpoint": False}
    page.reload()
    page.wait_for_selector("h2")
    assert not page.locator("label.check", has_text="monitor_content").locator("input").is_checked()


def test_role_description_edit_is_saved_to_the_file(app):
    page, path, _ = app
    go(page, "roles")
    page.fill("textarea >> nth=0", "Runs the program and signs off weekly.")
    save(page)
    assert "Runs the program and signs off weekly." in [r["description"] for r in S.load(path)["roles"]]


def test_stressor_sliders_stack_and_all_to_max_and_reset(app):
    page, path, _ = app
    go(page, "people")
    page.click("button.row:has-text('Dana Whitfield')")
    page.locator("input[data-stressor=bankruptcy]").fill("60")
    page.locator("input[data-stressor=marital]").fill("70")
    assert page.inner_text("#stress-count").startswith("2 of 12")
    save(page)
    dana = next(e for e in S.load(path)["employees"] if e["name"] == "Dana Whitfield")
    assert dana["stress"] == [{"kind": "bankruptcy", "level": 60}, {"kind": "marital", "level": 70}]
    page.reload()
    page.wait_for_selector("h2")
    go(page, "people")
    page.click("button.row:has-text('Dana Whitfield')")
    assert page.locator("input[data-stressor=bankruptcy]").input_value() == "60"
    assert page.locator("input[data-stressor=marital]").input_value() == "70"
    page.click("#all-max")
    assert page.inner_text("#stress-count").startswith("12 of 12")
    save(page)
    dana = next(e for e in S.load(path)["employees"] if e["name"] == "Dana Whitfield")
    assert len(dana["stress"]) == 12 and all(s["level"] == 100 and set(s) == {"kind", "level"} for s in dana["stress"])
    page.click("#reset-stress")
    save(page)
    dana = next(e for e in S.load(path)["employees"] if e["name"] == "Dana Whitfield")
    assert "stress" not in dana


def test_npc_has_no_stressor_sliders_and_sixth_ai_agent_blocks_save(app):
    page, _, _ = app
    go(page, "people")
    page.click("button.row:has-text('Marcus Hale')")
    assert page.locator("input[data-stressor]").count() == 0
    page.select_option("select >> nth=3", "ai")  # Kind
    page.wait_for_selector("text=problem")
    assert page.is_disabled("#save")
    assert "6 AI agents" in page.inner_text("#problems")


def test_ttp_search_finds_atlas_prompt_injection_and_allows_it_for_an_attacker(app):
    page, path, _ = app
    go(page, "ttp")
    page.click("button[data-fw=atlas]")
    page.fill("#ttp-search", "prompt injection")
    page.wait_for_selector("[data-add='AML.T0051']")
    assert "null" not in page.inner_text("#ttp-results")
    # A 13-character sub-technique id must fit its column instead of running into the name beside it.
    page.fill("#ttp-search", "AML.T0051.000")
    page.wait_for_selector("[data-add='AML.T0051.000']")
    assert page.evaluate("() => { const e = document.querySelector('#ttp-results .id'); return e.scrollWidth <= e.clientWidth; }")
    page.fill("#ttp-search", "prompt injection")
    page.wait_for_selector("[data-add='AML.T0051']")
    page.click("[data-add='AML.T0051']")
    assert page.locator("#allowed-list [data-technique='AML.T0051']").count() == 1
    save(page)
    assert "AML.T0051" in next(a for a in S.load(path)["attackers"] if a["mode"] != "none")["allowed_techniques"]


def test_attacker_step_takes_a_technique_from_the_picker(app):
    page, path, _ = app
    go(page, "attackers")
    page.select_option("select >> nth=1", "scripted")  # Mode
    page.click("#add-step")
    page.fill("#ttp-search", "valid accounts")
    page.click("[data-add='T1078']")
    page.wait_for_selector(".step [data-technique='T1078']")
    save(page)
    atk = next(a for a in S.load(path)["attackers"] if a["mode"] == "scripted")
    assert atk["steps"][0]["technique_ids"] == ["T1078"]


def test_chimera_import_builds_a_scripted_profile_and_flags_the_mobile_id(app):
    page, path, _ = app
    go(page, "attackers")
    page.set_input_files("#chimera-file", str(FIXTURES / "gen_attack_5.json"))
    page.wait_for_selector("text=Chimera import notes")
    assert "T1630.002" in page.inner_text(".problems")
    assert page.locator(".step").count() == 3
    save(page)
    atk = next(a for a in S.load(path)["attackers"] if a.get("source") == "chimera:gen_attack_5")
    assert atk["mode"] == "scripted" and [s["step"] for s in atk["steps"]] == [1, 2, 3]


def test_org_unit_cannot_move_under_its_descendant_or_be_removed_with_people(app):
    page, path, _ = app
    go(page, "org")
    page.click(".node:has-text('Executive Office')")
    parent = page.locator("select >> nth=0")
    options = parent.locator("option").all_inner_texts()
    assert "Systems Engineering" not in options and "Executive Office" not in options
    assert page.is_disabled("#remove-unit")
    page.click("#add-subunit")
    page.fill("input[type=text] >> nth=0", "Quality")
    save(page)
    assert any(u["name"] == "Quality" and u["parent"] == "exec" for u in S.load(path)["org"]["units"])


def test_personal_data_added_after_a_save_still_reaches_the_file(app):
    page, path, _ = app
    go(page, "people")
    page.click("button.row:has-text('Priya Raman')")  # an NPC with no personal record: the screen creates an empty one
    page.fill("input[type=text] >> nth=0", "Priya R. Raman")
    save(page)  # the empty personal record is left out of the file
    page.once("dialog", lambda d: d.accept("salary_band"))
    page.click("text=Add field")
    page.fill("div.grid:has-text('salary_band') input", "band-B")  # same screen, after a save: must reach the live scenario
    assert "Unsaved changes" in page.inner_text("header.bar")
    save(page)
    npc = next(e for e in S.load(path)["employees"] if e["id"] == "e_assist")
    assert npc["name"] == "Priya R. Raman" and npc["personal"] == {"salary_band": "band-B"}


def test_normal_weeks_screen_edits_variation_surge_and_tasking_and_saves_them(app):
    """Intent: SCR-82 normal-weeks, the variation, surge and tasking settings are editable in the editor and saved to the file."""
    page, path, errors = app
    go(page, "normalweeks")
    page.get_by_label("Daily volume spread (coefficient of variation, default 0.25)").fill("0.4")
    page.get_by_role("button", name="Add surge").click()
    page.get_by_label("Name").last.fill("Year-end close")
    page.get_by_role("button", name="Add tasking record").click()
    page.get_by_label("Title").last.fill("Vendor cost check")
    save(page)
    sc = S.load(path)
    assert sc["run"]["npc"]["variation"] == {"daily_cv": 0.4}
    assert "Year-end close" in [s["name"] for s in sc["surges"]] and "Vendor cost check" in [t["title"] for t in sc["tasking"]]
    assert errors == []
