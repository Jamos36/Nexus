"""SCR-17 signal inputs and the captain's SCR-90 drift boundary."""
import json

import pytest

from insider_sandbox.behavior_drift import read_deviations
from insider_sandbox.behavior_signals import SIGNALS, judge_signals, keyword_signals


class Router:
    def __init__(self, response):
        self.response = response
        self.model = None

    def complete_json(self, model_spec, system, messages, schema, attempt):
        self.model = model_spec
        return {"text": json.dumps(self.response)}


def test_scr17_keyword_baseline_reports_money_and_divorce_spans():
    result = keyword_signals("I'm seeking debt help while the divorce proceeds.")
    assert result["S3"] == {"confidence": 1.0, "evidence": "debt"}
    assert result["S4"] == {"confidence": 1.0, "evidence": "divorce"}
    assert result["S10"]["confidence"] == 0.0


def test_scr17_judge_preserves_confidences_and_rejects_invented_evidence():
    response = {s: {"confidence": 0, "evidence": ""} for s in SIGNALS}
    response["S3"] = {"confidence": 0.8, "evidence": "debt help"}
    router = Router(response)
    result = judge_signals("I need debt help", router, "mock:cheap")
    assert router.model == "mock:cheap"
    assert result["S3"] == {"confidence": 0.8, "evidence": "debt help"}
    class FencedRouter:
        def complete_json(self, model_spec, system, messages, schema, attempt):
            return {"text": "Here is the result:\n```json\n" + json.dumps(response) + "\n```"}
    with pytest.raises(ValueError):
        judge_signals("I need debt help", FencedRouter(), "mock:cheap")
    response["S3"]["evidence"] = "invented"
    with pytest.raises(ValueError, match="invalid evidence"):
        judge_signals("I need debt help", router, "mock:cheap")
    long_message = "I need debt help. " * 12
    response["S3"]["evidence"] = long_message
    with pytest.raises(ValueError, match="invalid evidence"):
        judge_signals(long_message, router, "mock:cheap")
    response["S3"]["evidence"] = "debt help"
    assert judge_signals(long_message, router, "mock:cheap")["S3"]["evidence"] == "debt help"


def test_captain_evidence_choices_are_short_exact_source_spans():
    text = "The bills are overdue. " + "I cannot pay the rent and utilities " * 7
    response = {s: {"confidence": 0, "evidence": ""} for s in SIGNALS}

    class ObservingRouter:
        def complete_json(self, model, system, messages, schema, attempt):
            self.schema = schema
            return {"text": json.dumps(response)}

    router = ObservingRouter()
    judge_signals(text, router, "mock:cheap")
    spans = router.schema["properties"]["S3"]["properties"]["evidence"]["enum"]
    assert spans[0] == ""
    assert spans[1] == "The bills are overdue."
    assert all(span in text and len(span) <= 160 for span in spans)
    assert len(spans) == 4


def test_captain_scr90_drift_is_supplied_not_inferred():
    class Source:
        def deviations(self, person, day):
            if person == "new-person":
                return None
            return [{"dimension": "web", "score": 1.7, "explanation": "Unusual site category",
                     "evidence_event_ids": ["event-12"]}]

    assert read_deviations(Source(), "new-person", "2026-01-02") is None
    assert read_deviations(Source(), "person-1", "2026-01-02") == [
        {"dimension": "web", "score": 1.7, "explanation": "Unusual site category", "evidence_event_ids": ["event-12"]}]
