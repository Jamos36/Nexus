"""Captain's SCR-67 request: hidden events must not reveal themselves in defender logs."""
from datetime import datetime, timedelta

import pytest

from insider_sandbox.bus import EventBus, PayloadRegistry, Store
from insider_sandbox.envelope import defender_view


def stream(hidden):
    bus = EventBus(Store(), PayloadRegistry(), "fixture", wall_clock=lambda: "fixed")
    bus.scenario_hash = "different-secret-scenario" if hidden else "ordinary-scenario"
    at = datetime(2026, 3, 2, 9)
    bus.emit(service="fixture", category="chat", action="chat.post", summary="first", sim_dt=at,
             payload={"text": "Morning"}, skip_payload_check=True)
    if hidden:
        for offset in range(3):
            bus.emit(service="stressor", category="stress", action="stressor.changed", summary="hidden",
                     sim_dt=at + timedelta(seconds=offset), truth={"ground_truth_event": True}, skip_payload_check=True)
    bus.emit(service="fixture", category="chat", action="chat.post", summary="second", sim_dt=at,
             payload={"text": "Hello"}, skip_payload_check=True)
    return [view for event in bus.stream() if (view := defender_view(event))]


def test_captain_hidden_events_do_not_shift_defender_sequence_clock_or_ids():
    clean = stream(False)
    hidden = stream(True)
    assert clean == hidden
    assert [e["seq"] for e in hidden] == [1, 2]
    assert [e["sim_ts"] for e in hidden] == ["2026-03-02T09:00:00.000Z", "2026-03-02T09:00:00.001Z"]


def test_captain_legacy_event_export_fails_closed():
    bus = EventBus(Store(), PayloadRegistry(), "legacy")
    event = bus.emit(service="fixture", category="chat", action="chat.post", summary="message", skip_payload_check=True)
    event["truth"].pop("public_seq")
    with pytest.raises(ValueError, match="legacy event"):
        defender_view(event)
    bus.store.close()
