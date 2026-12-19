"""Intent: SCR-15 part ui-editors. The editors save one valid, versioned scenario file; monitor_content and monitor_endpoint come from SCR-18;
Chimera attack files import into attacker profiles (SCR-15 attackers screen)."""
import json
import shutil
import threading
import urllib.error
import urllib.request

import pytest
import yaml

from conftest import EXAMPLE, FIXTURES
from insider_sandbox import norms, scenario as S, workplace as W
from insider_sandbox.ui.server import serve


@pytest.fixture
def ui(tmp_path):
    path = tmp_path / "scenario.yaml"
    shutil.copy(EXAMPLE, path)
    srv = serve(path, 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]

    def call(method, url, body=None, headers=None, host=None):
        data = None if body is None else json.dumps(body).encode()
        h = {"Content-Type": "application/json", **(headers or {})}
        if host:
            h["Host"] = host
        req = urllib.request.Request(f"http://127.0.0.1:{port}{url}", data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    yield call, path
    srv.shutdown()
    srv.server_close()


def test_edit_saves_a_valid_file_and_a_version_copy(ui):
    call, path = ui
    status, cur = call("GET", "/api/scenario")
    sc = cur["scenario"]
    sc["roles"][0]["description"] = "Edited in the role editor."
    sc["version"] = "1.0.1"
    status, saved = call("PUT", "/api/scenario", {"scenario": sc, "base_hash": cur["hash"]})
    assert status == 200 and saved["version"] == "1.0.1"
    on_disk = S.load(path)  # loads through the schema, so the file is valid
    assert on_disk["roles"][0]["description"] == "Edited in the role editor."
    assert saved["hash"] == S.scenario_hash(on_disk)
    hist = call("GET", "/api/history")[1]
    assert [(h["version"], h["hash"]) for h in hist] == [("1.0.1", saved["hash"])]


def test_invalid_scenario_is_refused_and_file_stays_as_it_was(ui):
    call, path = ui
    before = path.read_text(encoding="utf-8")
    sc = call("GET", "/api/scenario")[1]["scenario"]
    npc = next(e for e in sc["employees"] if e["kind"] == "npc")
    npc["kind"] = "ai"
    status, body = call("PUT", "/api/scenario", {"scenario": sc})
    assert status == 422 and any("6 AI agents" in p for p in body["problems"])
    assert path.read_text(encoding="utf-8") == before


def test_save_after_the_file_changed_elsewhere_is_a_conflict(ui):
    call, path = ui
    cur = call("GET", "/api/scenario")[1]
    other = yaml.safe_load(path.read_text(encoding="utf-8"))
    other["version"] = "9.9.9"
    path.write_text(S.dump(other), encoding="utf-8")
    status, body = call("PUT", "/api/scenario", {"scenario": cur["scenario"], "base_hash": cur["hash"]})
    assert status == 409 and "reload" in body["error"]
    assert yaml.safe_load(path.read_text(encoding="utf-8"))["version"] == "9.9.9"


def test_monitoring_toggles_saved_by_the_editor_reach_the_workplace_tools(ui):
    call, path = ui
    cur = call("GET", "/api/scenario")[1]
    sc = cur["scenario"]
    assert W.monitoring(sc) == {"monitor_content": True, "monitor_endpoint": True}
    sc["environment"]["monitoring"] = {"monitor_content": False, "monitor_endpoint": False}
    assert call("PUT", "/api/scenario", {"scenario": sc, "base_hash": cur["hash"]})[0] == 200
    saved = S.load(path)
    assert W.monitoring(saved) == {"monitor_content": False, "monitor_endpoint": False}
    notice = norms.monitoring_notice(saved)  # the logon notice names exactly the layers that are on
    assert "what you type and send" not in notice and "activity on your workstation" not in notice


def test_unit_cannot_be_moved_under_its_own_descendant(scenario):
    units = {u["id"]: u for u in scenario["org"]["units"]}
    units["exec"]["parent"] = "eng"  # eng sits under prog under exec
    with pytest.raises(S.ScenarioError, match="parent chain loops"):
        S.validate(scenario)


@pytest.mark.parametrize("kw", [{"host": "evil.example"}, {"headers": {"Origin": "http://evil.example"}}])
def test_foreign_host_or_origin_cannot_read_or_write(ui, kw):
    call, path = ui
    before = path.read_text(encoding="utf-8")
    cur = call("GET", "/api/scenario")[1]
    status, _ = call("PUT", "/api/scenario", {"scenario": cur["scenario"]}, **kw)
    assert status == 403
    assert path.read_text(encoding="utf-8") == before
    if "host" in kw:
        assert call("GET", "/api/scenario", host=kw["host"])[0] == 403


def test_tool_catalog_lists_the_sandbox_tools_for_the_step_editor(ui):
    tools = ui[0]("GET", "/api/tools")[1]
    assert {"logon", "files.read", "web.upload", "messaging.send", "iam.grant"} <= set(tools)
    assert "path" in tools["files.read"]["args"]


def test_chimera_import_flags_mobile_and_unknown_ids_and_maps_every_step(ui):
    call, _ = ui
    raw = json.loads((FIXTURES / "gen_attack_5.json").read_text(encoding="utf-8"))
    raw["how"][0]["technique_id"] = ["T9999"]
    status, prof = call("POST", "/api/chimera/import", raw)
    assert status == 200 and prof["mode"] == "scripted" and len(prof["steps"]) == 3
    flags = {(f["technique_id"], f["flag"]) for f in prof["flags"]}
    assert ("T1630.002", "non-enterprise") in flags and ("T9999", "unknown") in flags
    assert sum(1 for f in prof["flags"] if f["technique_id"] == "T1630.002") == 1


def test_non_chimera_json_is_a_bad_request(ui):
    assert ui[0]("POST", "/api/chimera/import", {"hello": 1})[0] == 400


def test_ttp_library_holds_both_frameworks_with_the_versions_the_plan_names():
    lib = json.loads((__import__("insider_sandbox.ui.server", fromlist=["STATIC"]).STATIC / "ttp_library.json").read_text(encoding="utf-8"))
    assert lib["attack"]["version"] == "20.1" and lib["atlas"]["version"] == "2026.11"
    ids = {t["id"] for t in lib["attack"]["techniques"]}
    assert {"T1078", "T1213", "T1560", "T1567.002"} <= ids  # the plan's example attack chain
    assert "AML.T0051" in {t["id"] for t in lib["atlas"]["techniques"]}
    assert lib["attack"]["revoked"]["T1086"] == "T1059.001" and lib["attack"]["revoked"]["T1214"] == "T1552.002"
    assert "T1086" not in ids


def test_normal_weeks_settings_save_and_a_bad_record_is_refused(ui):
    """Intent: SCR-82 normal-weeks, the variation, tasking, surge and travel settings are editable and saved to the file."""
    call, path = ui
    _, cur = call("GET", "/api/scenario")
    sc = cur["scenario"]
    sc["run"]["npc"]["variation"] = {"daily_cv": 0.4}
    sc["surges"].append({"id": "SRG-X", "name": "Audit", "units": ["fin"], "from_day": 2, "to_day": 3, "volume": 2})
    sc["tasking"].append({"id": "TKT-X", "assignee": "e_fin2", "title": "Check", "from_day": 2, "to_day": 2, "units": ["eng"]})
    status, saved = call("PUT", "/api/scenario", {"scenario": sc, "base_hash": cur["hash"]})
    assert status == 200
    on_disk = S.load(path)
    assert on_disk["run"]["npc"]["variation"] == {"daily_cv": 0.4} and {s["id"] for s in on_disk["surges"]} >= {"SRG-X"}
    sc["tasking"][-1]["assignee"] = "e_nobody"
    status, body = call("PUT", "/api/scenario", {"scenario": sc, "base_hash": saved["hash"]})
    assert status >= 400 and "unknown employee" in json.dumps(body)
    assert call("GET", "/api/enums")[1]["tasking_systems"] == S.TASKING_SYSTEMS
