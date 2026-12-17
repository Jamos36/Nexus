"""The captain requested constrained signal judgments and one invalid-output retry."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from insider_sandbox.behavior_signals import judge_signals
from insider_sandbox.bus import Store
from insider_sandbox.router import ModelRouter, OllamaProvider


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

        def complete(self, *args):
            self.calls += 1
            return {"text": '{"S1": {}}'}

    router = Invalid()
    with pytest.raises(ValueError, match="exactly S1 through S12"):
        judge_signals("I am planning to take my own life tonight.", router, "ollama:local")
    assert router.calls == 2
