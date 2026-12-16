"""SCR-17 requires ten written examples per signal and sixty ordinary messages."""
from pathlib import Path

from insider_sandbox.behavior_fixture import evaluate_fixture
from insider_sandbox.bus import Store
from insider_sandbox.router import MockProvider, ModelRouter


def test_scr17_fixture_reports_per_signal_precision_and_recall():
    store = Store()
    try:
        router = ModelRouter({"mock": MockProvider()}, store)
        path = Path(__file__).parent / "fixtures" / "behavior" / "signals.json"
        result = evaluate_fixture(str(path), router, "mock:other")
        assert len(result["judge"]) == 12 and len(result["keyword"]) == 12
        assert result["keyword"]["S1"] == {"tp": 10, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0}
        assert result["judge"]["S1"] == {"tp": 10, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0}
    finally:
        store.close()
