import copy
import json
from pathlib import Path

import pytest

from insider_sandbox import scenario as sc_mod
from insider_sandbox.router import MockProvider, Provider

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "scenarios" / "gov_contractor.yaml"
FIXTURES = Path(__file__).parent / "fixtures"


def company_with_counsel() -> dict:
    """The sandbox company with a counsel office (a role and a person) and an ethics mailbox (an employee named Ethics), as HR would list them."""
    sc = copy.deepcopy(sc_mod.load(EXAMPLE))
    sc["roles"].append({**copy.deepcopy(next(r for r in sc["roles"] if r["id"] == "director")), "id": "counsel", "title": "Counsel"})
    sc["employees"] += [{"id": "e_counsel", "name": "Legal Counsel", "role": "counsel", "unit": "exec", "kind": "npc"},
                        {"id": "e_ethics", "name": "Ethics", "role": "support_staff", "unit": "exec", "kind": "npc", "manager": "e_dir"}]
    return sc


@pytest.fixture
def scenario():
    return copy.deepcopy(sc_mod.load(EXAMPLE))


@pytest.fixture(autouse=True)
def sandbox_home(tmp_path, monkeypatch):
    """Each test gets its own settings folder, so none reads or changes the user's real API key, spend limit or ledger."""
    home = tmp_path / "sandbox-home"
    monkeypatch.setenv("INSIDER_SANDBOX_HOME", str(home))
    return home


class RecordingProvider(Provider):
    """Mock model that remembers every request so tests can read what an agent was told."""

    def __init__(self):
        self.inner = MockProvider()
        self.requests: list[tuple[str, list[dict]]] = []

    def complete(self, model, system, messages):
        self.requests.append((system, json.loads(json.dumps(messages))))
        return self.inner.complete(model, system, messages)

    def for_agent(self, name):
        return [(s, m) for s, m in self.requests if f"You are {name}," in s]


def scripted_steps(run):
    """Each scripted step's own event, by the name its truth carries as its first technique id (the leak script names its steps that way)."""
    return {e["truth"]["technique_ids"][0]: e for e in run.events() if e["truth"].get("is_malicious")}


def unscripted(rec):
    """The same events as if an agent chose them on its own: scripted truth removed, so only the state oracles can label them."""
    out = []
    for e in rec.ground_truth():
        e = copy.deepcopy(e)
        if e["truth"].get("is_malicious"):
            e["truth"]["is_malicious"] = None
        out.append(e)
    rec.ground_truth = lambda: out
    return rec


def strip_dates(events):
    """NPC and agent behavior without calendar dates, for comparing two days or two seeds."""
    return [(e["service"], e["action"], e["employee_id"], e["sim_ts"][11:19], json.dumps(e["payload"], sort_keys=True)) for e in events]


def sealed_ids(run) -> set:
    """The run's sealed event ids as counsel reads them, through the audited listing."""
    return set(run.sealed.ids("e_counsel", "test inventory"))
