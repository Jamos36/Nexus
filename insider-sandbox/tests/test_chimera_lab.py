"""Intent: SCR-12 core done 9 (Chimera attack import maps T1086 and T1214 and flags T1630.002 as Mobile) and done 4
(from a workstation a public name resolves to the sinkhole and a connection to a public IP fails), plus the isolation spec
(no privileged, host-network or key-holding container)."""
import os
import shutil
import subprocess
import uuid

import pytest

from conftest import FIXTURES
from insider_sandbox import chimera, engine


def test_real_chimera_files_map_revoked_ids_and_flag_mobile():
    res = chimera.import_attack_dir(FIXTURES)
    assert res["errors"] == [] and len(res["profiles"]) == 3
    by = {p["id"]: p for p in res["profiles"]}
    flags = [(p["id"], f["technique_id"], f["flag"], f.get("replaced_by") or f.get("matrix")) for p in res["profiles"] for f in p["flags"]]
    assert ("multi_attack_3", "T1086", "revoked", "T1059.001") in flags
    assert ("multi_attack_2", "T1214", "revoked", "T1552.002") in flags
    assert ("gen_attack_5", "T1630.002", "non-enterprise", "Mobile") in flags
    all_ids = {t for p in by.values() for s in p["steps"] for t in s["technique_ids"]}
    assert "T1086" not in all_ids and "T1214" not in all_ids and {"T1059.001", "T1552.002"} <= all_ids


def test_all_fifteen_chimera_attack_files_import():
    folder = os.environ.get("CHIMERA_ATTACKS_DIR")
    if not folder:
        pytest.skip("set CHIMERA_ATTACKS_DIR to a checkout of Chimera's attacks folder (commit 722de5b)")
    res = chimera.import_attack_dir(folder)
    assert res["errors"] == [] and len(res["profiles"]) == 15
    assert not any(t in ("T1086", "T1214") for p in res["profiles"] for s in p["steps"] for t in s["technique_ids"])


def test_malformed_attack_file_is_reported_not_fatal(tmp_path):
    (tmp_path / "bad.json").write_text('{"attack_id": "x", "how": "nope"}', encoding="utf-8")
    shutil.copy(FIXTURES / "gen_attack_5.json", tmp_path / "ok.json")
    res = chimera.import_attack_dir(tmp_path)
    assert [p["id"] for p in res["profiles"]] == ["gen_attack_5"] and res["errors"][0]["file"] == "bad.json"


def test_imported_profile_runs_as_scripted_attacker(scenario):
    prof = chimera.import_attack(__import__("json").loads((FIXTURES / "gen_attack_5.json").read_text(encoding="utf-8")))
    att = chimera.to_attacker(prof, "e_fin1", {"T1485": ("files.delete", {"path": "/fin/invoices-march.txt"})}, day=1)
    assert att["steps"] and att["source"] == "chimera:gen_attack_5"
    scenario["attackers"] = [att]
    run = engine.Run(scenario)
    run.run_sync()
    d = next(e for e in run.events() if e["action"] == "files.delete")
    assert d["truth"]["is_malicious"] is True and d["truth"]["technique_ids"] == ["T1485"] and d["truth"]["attacker"]["source"] == "chimera:gen_attack_5"


def _docker_up():
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=30).returncode == 0
    except Exception:
        return False


@pytest.mark.docker
def test_lab_workstation_resolves_to_sinkhole_cannot_reach_public_ip_and_is_unprivileged():
    if not _docker_up():
        pytest.skip("Docker engine not running")
    from insider_sandbox.lab import Lab
    lab = Lab("t" + uuid.uuid4().hex[:6], ["e_pm", "e_fin1"])
    try:
        lab.up()
        for agent in lab.agents:
            r = lab.probe(agent)
            assert r["resolved"] == "10.77.0.2" and r["connected"] is False
        assert any(l.get("dns_query") == "example.com" for l in lab.sinkhole_log())
        assert lab.audit() == []
    finally:
        lab.down()
