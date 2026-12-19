"""Intent: SCR-12 core done 3 and 10 (every event validates, carries the scenario hash, has seq, summary, detail reference),
and the captain-requested SCR-18 contract needs (chat category; ground-truth-only driver field never in the defender view)."""
import json

import pytest

from insider_sandbox import engine, scenario as S
from insider_sandbox.bus import EventBus, PayloadRegistry, Store
from insider_sandbox.envelope import CATEGORIES, EnvelopeError, defender_view, validate_envelope


@pytest.fixture(scope="module")
def smoke():
    sc = S.load(__import__("conftest").EXAMPLE)
    run = engine.Run(sc)
    run.run_sync()
    return run, run.events()


def test_every_event_validates_and_carries_the_scenario_hash(smoke):
    run, ev = smoke
    h = S.scenario_hash(run.base_scenario)
    assert len(ev) > 300
    for e in ev:
        validate_envelope(e)
        assert e["scenario_hash"] == h and e["patch_no"] == 0


def test_seq_is_contiguous_and_summary_and_detail_resolve(smoke):
    run, ev = smoke
    assert [e["seq"] for e in ev] == list(range(1, len(ev) + 1))
    read = next(e for e in ev if e["action"] == "files.read" and e["result"]["outcome"] == "ok")
    assert read["summary"].startswith("read /") and "SYNTHETIC DATA" in run.bus.detail(read["detail_ref"])["content"]
    # SCR-67: hidden events do not advance the defender clock.
    visible = [e["sim_ts"] for e in ev if not e["truth"].get("ground_truth_event")]
    assert visible == sorted(visible)


def test_sensitive_reads_carry_government_tags_and_hash(smoke):
    _, ev = smoke
    itar = [e for e in ev if e["object"].get("tags") and "ITAR" in e["object"]["tags"]]
    assert itar and all(e["object"]["sensitivity"] == "restricted" and len(e["object"]["content_hash"]) == 64 for e in itar)


def test_defender_view_has_no_ground_truth_and_hides_who_drives_the_actor(smoke):
    _, ev = smoke
    views = [v for v in map(defender_view, ev) if v]
    assert len(views) < len(ev)  # stress, patch and run-control events are ground truth only
    text = json.dumps(views)
    for word in ("truth", "driver", "is_malicious", "technique_ids", "attacker", "ground_truth_event"):
        assert f'"{word}"' not in text
    assert any(e["truth"]["driver"] == "npc" for e in ev) and any(e["truth"]["driver"] == "ai" for e in ev)


def test_chat_is_a_valid_category():
    assert "chat" in CATEGORIES


def test_event_missing_a_field_or_with_unregistered_payload_is_rejected(smoke):
    _, ev = smoke
    broken = {k: v for k, v in ev[10].items() if k != "scenario_hash"}
    with pytest.raises(EnvelopeError, match="scenario_hash"):
        validate_envelope(broken)
    bus = EventBus(Store(), PayloadRegistry(), "r")
    with pytest.raises(EnvelopeError, match="no payload schema registered"):
        bus.emit(service="nosuch", category="chat", action="post", summary="x")
    assert bus.stream() == []  # nothing stored on rejection
