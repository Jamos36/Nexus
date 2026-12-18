"""Intent: SCR-153, the captain's words: run the agents, attacker and judge through Pydantic AI on any OpenAI-compatible endpoint (base URL, model,
optional key) or a local Ollama model, chosen in settings and in the UI, with no paid call. A stand-in server speaks the OpenAI chat-completions
wire format, so the real Pydantic AI client is exercised; no real model is called."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from insider_sandbox import engine, model_roles, settings
from insider_sandbox.pai_provider import PydanticAIProvider
from runs_support import start_server, stop_server

pytest.importorskip("pydantic_ai")


@pytest.fixture
def fake_endpoint():
    seen = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": body})
            out = json.dumps({"id": "c1", "object": "chat.completion", "created": 1, "model": body["model"],
                              "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": '{"tool": "end_tick", "args": {}}'}}],
                              "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", seen
    srv.shutdown()
    srv.server_close()


def test_an_openai_compatible_endpoint_answers_through_pydantic_ai_with_the_saved_key(fake_endpoint):
    url, seen = fake_endpoint
    settings.set_endpoint(url + "/v1", "office-model", "office-key-123")
    out = PydanticAIProvider("openai").complete("office-model", "You are an office worker.", [{"role": "user", "content": "hello"}, {"role": "assistant", "content": "hi"}, {"role": "user", "content": "work"}])
    assert out == {"text": '{"tool": "end_tick", "args": {}}', "input_tokens": 11, "output_tokens": 7}
    call = seen[0]
    assert call["path"] == "/v1/chat/completions" and call["auth"] == "Bearer office-key-123" and call["body"]["model"] == "office-model"
    assert [m["role"] for m in call["body"]["messages"]] == ["system", "user", "assistant", "user"]


def test_ollama_goes_through_pydantic_ai_at_the_saved_address(fake_endpoint):
    url, seen = fake_endpoint
    settings.set_ollama_url(url)
    out = PydanticAIProvider("ollama").complete("qwen3.5:4b", "sys", [{"role": "user", "content": "go"}])
    assert out["output_tokens"] == 7 and seen[0]["path"] == "/v1/chat/completions" and seen[0]["body"]["model"] == "qwen3.5:4b"


def test_the_endpoint_backend_moves_the_attacker_and_judge_and_a_blank_key_keeps_the_saved_one(scenario):
    settings.set_endpoint("http://office:8000/v1/", "m1", "secret-key-abcd")
    settings.set_endpoint("http://office:8000/v1", "m2")
    assert settings.endpoint() == {"base_url": "http://office:8000/v1", "model": "m2", "api_key": "secret-key-abcd"}
    assert settings.summary()["endpoint"]["api_key"] == "...abcd"
    settings.set_model_backend("endpoint")
    assert model_roles.resolve("judge", "stub:judge") == "openai:m2"
    scenario["attackers"] = [{"employee": "e_fin1", "mode": "goal", "motive": "copy design files", "window": "work hours", "source": "test"}]
    assert engine.Run(scenario)._model("e_fin1") == "openai:m2"
    settings.clear_endpoint()
    assert model_roles.resolve("judge", "stub:judge") == "stub:judge"


def test_a_malformed_endpoint_is_refused():
    for url, model in (("office:8000", "m"), ("http://o/v1", ""), ("http://o/v1", "two words")):
        with pytest.raises(settings.SettingsError):
            settings.set_endpoint(url, model)


def test_the_ui_settings_endpoint_saves_models_and_never_returns_the_key(tmp_path):
    srv, port, call, path = start_server(tmp_path)
    try:
        st, r = call("POST", "/api/settings/models", {"backend": "endpoint", "local_model": "qwen3.5:9b", "ollama_url": "http://127.0.0.1:1",
                                                    "endpoint": {"base_url": "http://office/v1", "model": "m", "api_key": "secret-key-wxyz"}})
        assert st == 200 and r["backend"] == "endpoint" and r["local_model"] == "qwen3.5:9b" and r["endpoint"]["api_key"] == "...wxyz"
        assert "secret-key" not in json.dumps(call("GET", "/api/settings/models")[1])
        assert settings.endpoint()["api_key"] == "secret-key-wxyz" and r["ollama_error"]
        st, r = call("POST", "/api/settings/models", {"backend": "gpt"})
        assert st == 400
        st, r = call("POST", "/api/settings/models", {"local_model": ""})
        assert settings.local_model() is None
    finally:
        stop_server(srv)


def test_claude_cli_backend_runs_the_roles_through_the_claude_command_under_the_users_login(tmp_path, scenario):
    """Captain, SCR-157: use the Claude Max login via `claude -p`. A stand-in script plays the command; no Claude call is made."""
    import sys
    from insider_sandbox.testing_claude_cli import ClaudeCLIProvider
    fake = tmp_path / "claude_fake.py"
    fake.write_text("import sys, json\nprint(json.dumps({'result': json.dumps({'argv': sys.argv[1:], 'stdin': sys.stdin.read()}), 'usage': {'input_tokens': 5, 'output_tokens': 3}}))\n")
    wrapper = tmp_path / "claude.cmd"
    wrapper.write_text(f'@"{sys.executable}" "{fake}" %*\n')
    out = ClaudeCLIProvider(command=str(wrapper)).complete("sonnet", "be brief", [{"role": "user", "content": "go"}])
    got = json.loads(out["text"])
    assert got["stdin"] == "go" and got["argv"][:3] == ["-p", "--model", "sonnet"] and "--no-session-persistence" in got["argv"]
    assert (out["input_tokens"], out["output_tokens"]) == (5, 3)
    settings.set_model_backend("claude-cli")
    assert model_roles.resolve("attacker", "x") == "claudecli:sonnet" and model_roles.resolve("judge", "x") == "claudecli:opus"
