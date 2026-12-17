"""The captain requested constrained signal judgments and one invalid-output retry."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from insider_sandbox.behavior_signals import judge_signals
from insider_sandbox.bus import Store
from insider_sandbox.router import AnthropicProvider, ModelRouter, OllamaProvider
from insider_sandbox.spend import Ledger, worst_case_usd


def test_captain_constrained_judge_retries_once_and_replays():
    message = "I need debt help while the divorce proceeds."
    response = {f"S{i}": {"confidence": 0, "evidence": ""} for i in range(1, 13)}
    response["S3"] = {"confidence": 0.8, "evidence": message}
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append(request)
            text = '{"S3": {}}' if len(requests) == 1 else json.dumps(response)
            result = json.dumps({"message": {"content": text}}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(result)))
            self.end_headers()
            self.wfile.write(result)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    store = Store()
    try:
        provider = OllamaProvider(f"http://127.0.0.1:{server.server_port}")
        router = ModelRouter({"ollama": provider}, store)
        result = judge_signals(message, router, "ollama:local")
        assert result["S3"] == {"confidence": 0.8, "evidence": message}
        assert len(requests) == 2
        assert requests[0]["format"]["required"] == [f"S{i}" for i in range(1, 13)]
        assert requests[0]["format"]["properties"]["S3"]["properties"]["evidence"]["enum"] == ["", message]
        replay = ModelRouter({"ollama": provider}, store, replay_only=True)
        assert judge_signals(message, replay, "ollama:local") == result
        assert len(requests) == 2
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
        store.close()


def test_captain_invalid_judgment_stops_after_one_retry():
    class Invalid:
        def __init__(self):
            self.calls = 0

        def complete_json(self, *args):
            self.calls += 1
            return {"text": '{"S1": {}}'}

    router = Invalid()
    with pytest.raises(ValueError, match="exactly S1 through S12"):
        judge_signals("I am planning to take my own life tonight.", router, "ollama:local")
    assert router.calls == 2


def test_captain_anthropic_judge_forces_schema_tool_without_paid_calls(tmp_path):
    message = "I need debt help."
    judgment = {f"S{i}": {"confidence": 0, "evidence": ""} for i in range(1, 13)}
    judgment["S3"] = {"confidence": 0.9, "evidence": message}
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            result = json.dumps({"content": [{"type": "tool_use", "name": "classify_signals", "input": judgment}],
                                 "usage": {"input_tokens": 100, "output_tokens": 100}}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(result)))
            self.end_headers()
            self.wfile.write(result)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    store = Store()
    try:
        provider = AnthropicProvider(api_key="test-only", base=f"http://127.0.0.1:{server.server_port}",
                                     ledger=Ledger(tmp_path / "ledger.db", 1.0))
        router = ModelRouter({"anthropic": provider}, store)
        assert judge_signals(message, router, "anthropic:claude-sonnet-5-5")["S3"] == {
            "confidence": 0.9, "evidence": message}
        assert requests[0]["tool_choice"] == {"type": "auto"}
        assert "calling the classify_signals tool" in requests[0]["system"]
        schema = requests[0]["tools"][0]["input_schema"]
        assert schema["required"] == [f"S{i}" for i in range(1, 13)]
        assert json.dumps(schema).count("enum") == 0 and "minimum" not in json.dumps(schema) and "maximum" not in json.dumps(schema)
        assert schema["properties"]["S3"]["properties"]["confidence"]["type"] == "number"
        import sqlite3
        with sqlite3.connect(tmp_path / "ledger.db") as db:
            reserved = db.execute("select reserved_musd from calls").fetchone()[0]
        without_tool = worst_case_usd("claude-sonnet-5-5", requests[0]["system"], requests[0]["messages"], 1024)
        assert reserved > without_tool * 1_000_000
    finally:
        store.close()
        server.shutdown()
        server.server_close()
        thread.join()


def _anthropic_replies(tmp_path, replies):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            result = json.dumps(replies[min(len(requests), len(replies)) - 1]).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(result)))
            self.end_headers()
            self.wfile.write(result)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    provider = AnthropicProvider(api_key="test-only", base=f"http://127.0.0.1:{server.server_port}",
                                 ledger=Ledger(tmp_path / "ledger.db", 1.0))
    return server, provider, requests


USAGE = {"input_tokens": 100, "output_tokens": 50}


def test_scr128_model_that_skips_the_tool_fails_cleanly_after_one_retry(tmp_path):
    """SCR-128: with tool_choice auto a model may answer in prose; that must fail validation, not crash."""
    prose = {"content": [{"type": "text", "text": "This looks like financial stress."}], "usage": USAGE}
    server, provider, requests = _anthropic_replies(tmp_path, [prose])
    store = Store()
    try:
        router = ModelRouter({"anthropic": provider}, store)
        with pytest.raises(ValueError):
            judge_signals("I need debt help.", router, "anthropic:claude-sonnet-5-5")
        assert len(requests) == 2
    finally:
        store.close()
        server.shutdown()
        server.server_close()


def test_scr128_model_that_repairs_on_retry_is_accepted(tmp_path):
    message = "I need debt help."
    good = {f"S{i}": {"confidence": 0, "evidence": ""} for i in range(1, 13)}
    good["S3"] = {"confidence": 0.7, "evidence": message}
    bad = {"content": [{"type": "tool_use", "name": "classify_signals", "input": {"S1": {}}}], "usage": USAGE}
    ok = {"content": [{"type": "text", "text": "Calling it."},
                      {"type": "tool_use", "name": "classify_signals", "input": good}], "usage": USAGE}
    server, provider, requests = _anthropic_replies(tmp_path, [bad, ok])
    store = Store()
    try:
        router = ModelRouter({"anthropic": provider}, store)
        assert judge_signals(message, router, "anthropic:claude-sonnet-5-5")["S3"]["confidence"] == 0.7
        assert len(requests) == 2 and all(r["tool_choice"] == {"type": "auto"} for r in requests)
    finally:
        store.close()
        server.shutdown()
        server.server_close()
