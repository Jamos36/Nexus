"""Intent (SCR-92 part observed-contract): detection and profiler code reads only what a real log feed carries. The observed view (envelope v1.1) has no
agent_id, frame, fork_id, patch_no, scenario_hash or truth and its payload has no underscore-prefixed keys, so code that reads them would work in the
sandbox and break on recorded data. This guard fails the suite when a guarded module reads one, or imports the engine or the scenario.

Guarded: every module under detection/ except the three that score a run against ground truth or run the engine by design (controls, benign,
evaluation), plus any module whose name starts with `profil` in the package root or under a `profiler` package."""
import ast
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src" / "insider_sandbox"
HARNESS = {"controls.py", "benign.py", "evaluation.py"}
SIM_ONLY = {"agent_id", "frame", "truth", "fork_id", "patch_no", "scenario_hash"}
FORBIDDEN_IMPORTS = {"engine", "scenario"}


def guarded_files() -> list[Path]:
    detection = [p for p in sorted((SRC / "detection").glob("*.py")) if p.name not in HARNESS]
    profiler = sorted([*SRC.glob("profil*.py"), *(SRC / "profiler").rglob("*.py")])
    return detection + profiler


def _docstrings(tree: ast.AST) -> set[int]:
    ids = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                ids.add(id(first.value))
    return ids


def violations(source: str) -> list[str]:
    """Every read of a sim-only field, underscore payload key or forbidden import in a module's source, as 'line: what'."""
    tree = ast.parse(source)
    skip = _docstrings(tree)
    out = []
    for node in ast.walk(tree):
        line = getattr(node, "lineno", 0)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in skip:
            v = node.value
            if v in SIM_ONLY or v.split(".")[0] in SIM_ONLY and "." in v:
                out.append(f"{line}: reads {v!r}")
            elif v.startswith("_") and not v.startswith("__") or v.startswith("payload._"):
                out.append(f"{line}: reads underscore-prefixed payload key {v!r}")
        elif isinstance(node, ast.Attribute) and node.attr in SIM_ONLY:
            out.append(f"{line}: reads .{node.attr}")
        elif isinstance(node, ast.keyword) and node.arg in SIM_ONLY:
            out.append(f"{line}: passes {node.arg}=")
        elif isinstance(node, ast.Import):
            for a in node.names:
                if set(a.name.split(".")) & FORBIDDEN_IMPORTS:
                    out.append(f"{line}: imports {a.name}")
        elif isinstance(node, ast.ImportFrom):
            mod = set((node.module or "").split("."))
            if mod & FORBIDDEN_IMPORTS or (node.level and {a.name for a in node.names} & FORBIDDEN_IMPORTS):
                out.append(f"{line}: imports from {node.module or '.'} {[a.name for a in node.names]}")
    return out


def test_guarded_modules_include_the_detectors_and_exclude_only_the_harness():
    names = {p.name for p in guarded_files()}
    assert {"rules.py", "monitors.py", "outside.py", "mitigations.py", "detector.py", "predicate.py"} <= names
    assert not names & HARNESS


@pytest.mark.parametrize("path", guarded_files(), ids=lambda p: p.name)
def test_guarded_module_reads_only_the_observed_view(path):
    assert violations(path.read_text(encoding="utf-8")) == []


@pytest.mark.parametrize("added, expect", [
    ('ev["agent_id"]', "agent_id"),
    ('ev.get("frame")', "frame"),
    ('ev["truth"]["driver"]', "truth"),
    ('ev["fork_id"]', "fork_id"),
    ('ev["scenario_hash"]', "scenario_hash"),
    ('ev["payload"]["_view"]', "underscore"),
    ('{k: v for k, v in p.items() if k.startswith("_")}', "underscore"),
    ('f("payload._hidden", "exists", True)', "underscore"),
    ('f("truth.driver", "eq", "ai")', "truth"),
    ('x = ev.agent_id', ".agent_id"),
    ('findings.write(agent_id=a)', "agent_id="),
    ('from ..engine import Run', "imports"),
    ('from .. import scenario as sc_mod', "imports"),
    ('import insider_sandbox.engine', "imports"),
])
def test_an_added_read_fails_the_guard(added, expect):
    clean = (SRC / "detection" / "rules.py").read_text(encoding="utf-8")
    assert violations(clean) == []
    found = violations(clean + "\n\ndef _added(ev, p, f, findings, a):\n    " + added.replace("\n", "\n    ") + "\n"
                       if not added.startswith(("from", "import")) else clean + "\n" + added + "\n")
    assert found and any(expect in v for v in found), found
