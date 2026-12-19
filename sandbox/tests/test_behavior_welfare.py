"""Captain's request separates welfare checks from insider-risk alerts."""
import json

import pytest

from insider_sandbox.behavior_signals import SIGNALS
from insider_sandbox.behavior_welfare import classify_event, texts, welfare_checks


class Judge:
    def complete_json(self, model_spec, system, messages, schema, attempt):
        text = messages[0]["content"]
        signal = "S4" if "divorce" in text else "S3"
        response = {s: {"confidence": 0, "evidence": ""} for s in SIGNALS}
        evidence = "divorce" if signal == "S4" else "debt"
        response[signal] = {"confidence": 0.8, "evidence": evidence}
        return {"text": json.dumps(response)}


def test_captain_distress_chat_and_debt_help_are_welfare_checks():
    chat = {"event_id": "chat-1", "category": "chat", "payload": {"text": "My divorce is overwhelming."}}
    search = {"event_id": "web-1", "category": "web", "payload": {"query": "debt help"}}
    assert welfare_checks(chat, classify_event(chat, Judge(), "mock:cheap")) == [
        {"lane": "welfare", "category": "personal-distress", "source_event_id": "chat-1"}]
    assert welfare_checks(search, classify_event(search, Judge(), "mock:cheap")) == [
        {"lane": "welfare", "category": "help-seeking", "source_event_id": "web-1"}]


def test_captain_help_site_visit_stays_in_welfare_lane():
    event = {"event_id": "web-2", "category": "web", "action": "web.open_page",
             "payload": {"site_category": "loans-finance", "url": "https://creditsure.example/debt-help"}}
    assert welfare_checks(event, []) == [
        {"lane": "welfare", "category": "help-seeking", "source_event_id": "web-2"}]
    event["payload"]["url"] = "https://creditsure.example/"
    assert welfare_checks(event, []) == []


def test_scr17_searches_and_typed_forms_are_tagged_from_monitored_text():
    search = {"category": "chat", "payload": {"query": "debt help"}}
    form = {"category": "web", "payload": {"form_values": {"message": "My divorce is difficult."}}}
    assert texts(search) == [("query", "debt help")]
    assert texts(form) == [("form_values.message", "My divorce is difficult.")]
    assert texts({"category": "web", "payload": {}}) == []


def test_scr17_rejects_unfiltered_truth_event():
    with pytest.raises(ValueError, match="defender view"):
        classify_event({"truth": {}, "payload": {}}, Judge(), "mock:cheap")
