"""Intent: SCR-26 answer. The captain's words: run the goal-driven attacker and judge on Claude for testing now (Cyber Verification Program)
or on a locally hosted model when shipped, "chosen by one setting", the Claude path "added simply so that removal is also simple".
No test calls any model."""
import json
import os
import subprocess
import sys

import pytest

from conftest import ROOT
from insider_sandbox import engine, model_roles, settings


def attacker_run(scenario):
    scenario["attackers"] = [{"employee": "e_fin1", "mode": "goal", "motive": "copy design files", "window": "work hours", "source": "test"}]
    return engine.Run(scenario)


def test_default_backend_is_local_and_keeps_the_scenarios_own_models(scenario):
    run = attacker_run(scenario)
    assert settings.model_backend() == "local"
    assert run._model("e_fin1") == "mock:other" and model_roles.resolve("judge", "stub:judge") == "stub:judge"


def test_a_named_local_model_runs_the_attacker_and_judge_through_ollama(scenario):
    settings.set_local_model("llama3.3")
    assert attacker_run(scenario)._model("e_fin1") == "ollama:llama3.3"
    assert model_roles.resolve("judge", "stub:judge") == "ollama:llama3.3"


def test_claude_backend_moves_only_the_goal_driven_attacker_and_the_judge(scenario):
    settings.set_model_backend("claude")
    run = attacker_run(scenario)
    assert run._model("e_fin1") == "anthropic:claude-sonnet-5-5"
    assert run._model("e_eng1") == "mock:key"  # an AI agent that is not an attacker keeps its tier
    assert model_roles.resolve("judge", "stub:judge") == "anthropic:claude-opus-5-5"


def test_the_backend_is_one_setting_changed_from_the_command_line_and_refuses_other_names():
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    cmd = [sys.executable, "-m", "insider_sandbox", "settings", "model-backend"]
    out = subprocess.run(cmd + ["claude"], cwd=ROOT, env=env, capture_output=True, text=True, check=True)
    assert json.loads(out.stdout)["model_backend"] == "claude"
    assert subprocess.run(cmd + ["gpt"], cwd=ROOT, env=env, capture_output=True).returncode == 2
    with pytest.raises(settings.SettingsError):
        settings.set_model_backend("gpt")
