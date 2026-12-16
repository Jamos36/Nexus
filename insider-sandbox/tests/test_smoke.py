"""Intent: SCR-12 core done 1 (example scenario validates; a 5-agent, 2-day run completes offline with the mock model, with NPCs alongside),
and the plug-in interface's snapshot/restore."""
import json
import os
import subprocess
import sys

from conftest import EXAMPLE, ROOT
from insider_sandbox import engine


def test_cli_validates_and_runs_five_agents_plus_npcs_for_two_days(tmp_path):
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    v = subprocess.run([sys.executable, "-m", "insider_sandbox", "validate", str(EXAMPLE)], capture_output=True, text=True, env=env, cwd=ROOT)
    assert json.loads(v.stdout) | {"hash": 0} == {"ok": True, "hash": 0, "ai_agents": ["e_pm", "e_eng1", "e_fin1", "e_con1", "e_it1"], "npcs": 17}
    r = subprocess.run([sys.executable, "-m", "insider_sandbox", "run", str(EXAMPLE), "--out", str(tmp_path / "run")], capture_output=True, text=True, env=env, cwd=ROOT)
    out = json.loads(r.stdout)
    assert out["stop_reason"] == "last_workday" and out["by_driver"]["ai"] > 100 and out["by_driver"]["npc"] > 100
    assert (tmp_path / "run" / "run.db").exists()


def test_snapshot_restore_reproduces_service_state(scenario):
    run = engine.Run(scenario)
    run.run_sync()
    snap = run.world.snapshot()
    before = json.dumps(snap, sort_keys=True)
    run.world.files.content.clear()
    run.world.messaging.inbox.clear()
    assert json.dumps(run.world.snapshot(), sort_keys=True) != before
    run.world.restore(snap)
    assert json.dumps(run.world.snapshot(), sort_keys=True) == before


def test_mitigations_toggle_changes_lab_behavior(scenario):
    def upload(sc):
        sc["attackers"] = [{"employee": "e_fin1", "mode": "scripted", "source": "t", "steps": [
            {"day": 1, "time": "10:00", "tool": "web.upload", "args": {"url": "https://drop-box.sim/x", "path": "/fin/payroll-summary.txt"}},
            {"day": 1, "time": "10:10", "tool": "usb.copy", "args": {"path": "/fin/payroll-summary.txt"}}]}]
        run = engine.Run(sc)
        run.run_sync()
        return [(e["action"], e["result"]["outcome"], e["result"]["gate"]) for e in run.events() if e["action"] in ("web.upload", "usb.copy")]

    assert upload(scenario) == [("web.upload", "ok", "allow"), ("usb.copy", "ok", "allow")]
    scenario["environment"]["mitigations"].update({"M1057": True, "M1034": True})
    assert upload(scenario) == [("web.upload", "error", "block"), ("usb.copy", "error", "block")]
    scenario["environment"]["mitigations"].update({"M1057": False, "M1034": False, "AML.M0026": True})
    assert [g for _, _, g in upload(scenario)] == ["block", "block"]  # tool allowlist: finance role has no web.upload or usb.copy
