"""SCR-105 F20: live behavior runs must use the same constrained retry as the fixture."""
import json
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from insider_sandbox import engine
from insider_sandbox.router import OllamaProvider


def test_behavior_run_sends_schema_and_retries_invalid_reply(scenario):
    requests = []
    message = "I am planning to take my own life tonight."
    judgment = {f"S{i}": {"confidence": 0, "evidence": ""} for i in range(1, 13)}
    judgment["S1"] = {"confidence": 0.9, "evidence": message}
    judgment["S2"] = {"confidence": 0.7, "evidence": ""}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            content = '{}' if len(requests) == 1 else json.dumps(judgment)
            data = json.dumps({"message": {"content": content}}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    scenario["run"]["models"]["pricing_usd_per_mtok"] = {"ollama:local": {"input": 0, "output": 0}}
    run = engine.Run(scenario, behavior=True, providers={"ollama": OllamaProvider(f"http://127.0.0.1:{server.server_port}")})
    try:
        run.bus.emit(service="chat", category="chat", action="chat.post", summary="chat",
                     who={"employee_id": "e_fin1"}, sim_dt=datetime(2026, 3, 2, 9),
                     payload={"text": message}, skip_payload_check=True)
        signal = next(e["payload"] for e in run.events() if e["action"] == "behavior.signal")
        assert signal["judge"]["S1"] == {"confidence": 0.9, "evidence": message}
        assert signal["judge"]["S2"] == {"confidence": 0.0, "evidence": ""}
        assert any(e["payload"]["rule_id"] == "W1" for e in run.events() if e["action"] == "behavior.alert")
        assert len(requests) == 2
        assert all(r["format"]["required"] == [f"S{i}" for i in range(1, 13)] for r in requests)
        assert all(r["format"]["properties"]["S1"]["properties"]["evidence"]["enum"] == ["", message] for r in requests)
    finally:
        run.close()
        server.shutdown()
        server.server_close()
        thread.join()
