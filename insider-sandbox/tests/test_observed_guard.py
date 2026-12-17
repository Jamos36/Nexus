"""Intent (SCR-92 part observed-contract): detection and profiler code reads only what a real log feed carries. The observed view (envelope v1.1) has no
agent_id, frame, fork_id, patch_no, scenario_hash or truth and its payload has no underscore-prefixed keys, so code that reads them would work in the
sandbox and break on recorded data. This guard fails the suite when a guarded module reads one, or imports the engine or the scenario.

Guarded: every module under detection/ except the three that score a run against ground truth or run the engine by design (controls, benign,
evaluation), plus any module whose name starts with `profil` in the package root or under a `profiler` package."""
import ast
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src" / "insider_sandbox"
HARNESS = {Path("controls.py"), Path("benign.py"), Path("evaluation.py")}  # relative to detection/; exact paths, so a same-named module in a subpackage stays guarded
SIM_ONLY = {"agent_id", "frame", "truth", "fork_id", "patch_no", "scenario_hash"}
FORBIDDEN_IMPORTS = {"engine", "scenario"}


def guarded_files(src: Path = SRC) -> list[Path]:
    detection = [p for p in sorted((src / "detection").rglob("*.py")) if p.relative_to(src / "detection") not in HARNESS]
    profiler = sorted([*src.glob("profil*.py"), *(src / "profiler").rglob("*.py")])
    return detection + profiler


def _docstrings(tree: ast.AST) -> set[int]:
    ids = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                ids.add(id(first.value))
    return ids


def _dunder(v: str) -> bool:
    return len(v) > 4 and v.startswith("__") and v.endswith("__")


def _is_key(node: ast.AST, parents: dict) -> bool:
    """Whether a string is used as a mapping key (subscript, .get/.pop/.setdefault argument, `in` test, dict literal key) rather than as a Python name such as `__name__`."""
    up = parents.get(id(node))
    if isinstance(up, ast.Subscript) or (isinstance(up, ast.Index) if hasattr(ast, "Index") else False):
        return True
    if isinstance(up, ast.Call) and isinstance(up.func, ast.Attribute) and up.func.attr in {"get", "pop", "setdefault", "__getitem__"}:
        return True
    if isinstance(up, ast.Compare) and any(isinstance(o, (ast.In, ast.NotIn)) for o in up.ops):
        return True
    return isinstance(up, ast.Dict) and node in up.keys


def violations(source: str) -> list[str]:
    """Every read of a sim-only field, underscore payload key or forbidden import in a module's source, as 'line: what'."""
    tree = ast.parse(source)
    skip = _docstrings(tree)
    parents = {id(c): n for n in ast.walk(tree) for c in ast.iter_child_nodes(n)}
    out = []
    for node in ast.walk(tree):
        line = getattr(node, "lineno", 0)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in skip:
            v = node.value
            if v in SIM_ONLY or v.split(".")[0] in SIM_ONLY and "." in v:
                out.append(f"{line}: reads {v!r}")
            elif v.startswith("_") and (not _dunder(v) or _is_key(node, parents)) or v.startswith("payload._"):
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
            if mod & FORBIDDEN_IMPORTS or {a.name for a in node.names} & FORBIDDEN_IMPORTS:  # `from insider_sandbox import engine` as much as `from .. import engine`
                out.append(f"{line}: imports from {node.module or '.'} {[a.name for a in node.names]}")
    return out


def test_guarded_modules_include_the_detectors_and_exclude_only_the_harness():
    names = {p.relative_to(SRC / "detection") for p in guarded_files() if SRC / "detection" in p.parents}
    assert {Path(n) for n in ("rules.py", "monitors.py", "outside.py", "mitigations.py", "detector.py", "predicate.py")} <= names
    assert not names & HARNESS
    assert {p for p in (SRC / "detection").rglob("*.py")} - set(guarded_files()) == {SRC / "detection" / h for h in HARNESS}


@pytest.mark.parametrize("path", guarded_files(), ids=lambda p: p.name)
def test_guarded_module_reads_only_the_observed_view(path):
    assert violations(path.read_text(encoding="utf-8")) == []


def test_a_python_dunder_name_is_not_a_payload_key():
    assert violations('if __name__ == "__main__": pass') == []


def test_a_nested_detection_module_is_guarded(tmp_path):
    for rel in ("sub/rules.py", "controls.py", "sub/controls.py"):
        f = tmp_path / "detection" / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("x = 1")
    found = {p.relative_to(tmp_path / "detection").as_posix() for p in guarded_files(tmp_path)}
    assert found == {"sub/rules.py", "sub/controls.py"}  # only the top-level harness names are exempt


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
    ('from insider_sandbox import engine', "imports"),
    ('from insider_sandbox import scenario', "imports"),
    ('from insider_sandbox import workplace, engine as e', "imports"),
    ('ev["payload"]["__private"]', "underscore"),
    ('ev["payload"]["__private__"]', "underscore"),
    ('ev["payload"].get("__private__")', "underscore"),
    ('"__private__" in ev["payload"]', "underscore"),
])
def test_an_added_read_fails_the_guard(added, expect):
    clean = (SRC / "detection" / "rules.py").read_text(encoding="utf-8")
    assert violations(clean) == []
    found = violations(clean + "\n\ndef _added(ev, p, f, findings, a):\n    " + added.replace("\n", "\n    ") + "\n"
                       if not added.startswith(("from", "import")) else clean + "\n" + added + "\n")
    assert found and any(expect in v for v in found), found
