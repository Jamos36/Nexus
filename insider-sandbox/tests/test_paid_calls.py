"""Intent: SCR-57. The sandbox user's words: "I'd like to have the user be able to manually add their API ... you are not allowed to
exceed", the amount being a spend limit the user enters beside their key. Paid calls use the saved key and never spend past the saved
limit, counted across runs. A stub on 127.0.0.1 stands in for the Messages API; no test calls the real API."""
import json
import os
import subprocess
import sys
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from conftest import ROOT
from insider_sandbox import engine, settings, spend
from insider_sandbox.router import AnthropicAPIError, AnthropicProvider
from insider_sandbox.spend import PaidCallsOff

KEY = "sk-ant-api03-Zx8wq2Lr5Tn0Vb7Kp3Hd6Fj9Mc1Ys4Gu-Qe5Ra2WXYZ"  # shaped like a real key; not one
# Every stub reply reports 1,000 input and 100 output tokens: on claude-sonnet-5-5 ($2 in, $10 out per million) $0.002 + $0.001.
PER_CALL_USD = 0.003


class StubMessagesAPI:
    """Answers POST /v1/messages like the API: one end_tick action and fixed usage. Records the key each request carried."""

    def __init__(self):
        self.keys: list[str] = []
        self.status = 200
        self.error_message = "Internal server error"
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                json.loads(self.rfile.read(int(self.headers["content-length"])))
                stub.keys.append(self.headers["x-api-key"])
                if stub.status == "hang up":
                    return  # the connection closes with no reply, as when a network drops after the request went out
                if stub.status != 200:
                    body = json.dumps({"type": "error", "error": {"type": "api_error", "message": stub.error_message}}).encode()
                else:
                    body = json.dumps({"type": "message", "role": "assistant", "stop_reason": "end_turn",
                                       "content": [{"type": "text", "text": json.dumps({"thought": "nothing else today", "tool": "end_tick", "args": {}})}],
                                       "usage": {"input_tokens": 1000, "output_tokens": 100, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}}).encode()
                self.send_response(stub.status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"


@pytest.fixture
def api():
    stub = StubMessagesAPI()
    yield stub
    stub.server.shutdown()
    stub.server.server_close()


def paid_run(scenario, api, model="claude-sonnet-5-5"):
    scenario["run"]["models"]["tiers"] = {"key": f"anthropic:{model}", "other": f"anthropic:{model}"}
    return engine.Run(scenario, providers={"anthropic": AnthropicProvider(base=api.base)})


def test_user_saves_key_and_limit_on_the_command_line_and_the_key_is_never_printed(sandbox_home):
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}

    def cli(*args, stdin=""):
        return subprocess.run([sys.executable, "-m", "insider_sandbox", "settings", *args], input=stdin, capture_output=True, text=True, env=env, cwd=ROOT)

    assert json.loads(cli("show").stdout)["paid_calls"] == "off until an API key and a spend limit are set"
    saved = cli("api-key", "--spend-limit", "113.07", stdin=KEY + "\n")
    shown = json.loads(saved.stdout)
    assert (shown["api_key"], shown["spend_limit_usd"], shown["remaining_usd"], shown["paid_calls"]) == ("sk-ant-...WXYZ", 113.07, 113.07, "on")
    assert KEY not in saved.stdout + saved.stderr
    assert json.loads((sandbox_home / "settings.json").read_text(encoding="utf-8"))["anthropic_api_key"] == KEY
    typo = cli("api-key", stdin="sk-ant api03 pasted with spaces\n")
    assert typo.returncode == 2 and "not an Anthropic API key" in typo.stderr and settings.api_key() == KEY


def test_paid_calls_use_the_saved_key_and_stop_before_spending_passes_the_limit(scenario, api):
    settings.set_api_key(KEY)
    settings.set_spend_limit(0.25)
    run = paid_run(scenario, api)
    assert run.run_sync() == "spend_limit" and run.events()[-1]["payload"]["reason"] == "spend_limit"
    calls = len(api.keys)
    assert calls > 0 and set(api.keys) == {KEY}
    assert calls * PER_CALL_USD <= 0.25  # what the stub billed
    totals = settings.ledger().totals()
    assert totals["spent_usd"] == pytest.approx(calls * PER_CALL_USD) and totals["in_flight_usd"] == 0


def test_the_limit_counts_every_run_together(scenario, api):
    settings.set_api_key(KEY)
    settings.set_spend_limit(0.25)
    assert paid_run(scenario, api).run_sync() == "spend_limit"
    assert paid_run(scenario, api).run_sync() == "spend_limit"
    assert len(api.keys) * PER_CALL_USD <= 0.25  # what the stub billed over both runs


@pytest.mark.parametrize("missing", ["key", "limit", "price"])
def test_no_paid_call_is_sent_without_a_saved_key_a_limit_and_a_known_price(scenario, api, missing):
    if missing != "key":
        settings.set_api_key(KEY)
    if missing != "limit":
        settings.set_spend_limit(10)
    run = paid_run(scenario, api, model="claude-unreleased-9" if missing == "price" else "claude-sonnet-5-5")
    with pytest.raises(PaidCallsOff, match={"key": "settings api-key", "limit": "settings spend-limit", "price": "no list price"}[missing]):
        run.run_sync()
    assert api.keys == [] and run.stop_reason == "paid_calls_off"


@pytest.mark.parametrize("failure", [500, "hang up"])
def test_a_call_whose_billing_is_unknown_still_counts_against_the_limit(api, failure):
    settings.set_api_key(KEY)
    settings.set_spend_limit(1)
    api.status = failure
    with pytest.raises(AnthropicAPIError if failure == 500 else ConnectionError):
        AnthropicProvider(base=api.base).complete("claude-sonnet-5-5", "You are a test.", [{"role": "user", "content": "hello"}])
    assert len(api.keys) == 1
    assert settings.ledger().totals()["spent_usd"] >= 1024 * 10 / 1e6  # at least the reply's whole max_tokens at $10 per million


@pytest.mark.parametrize("model, usage, usd", [
    ("claude-sonnet-5-5", {"input_tokens": 1000, "output_tokens": 100}, 0.003),
    # Haiku 5.5 past 100,000 prompt tokens: $0.50 in, $2.50 out per million.
    ("claude-haiku-5-5", {"input_tokens": 150_000, "output_tokens": 1000}, 0.0775),
    # US-only inference: $4 in, $20 out per million, times 1.1.
    ("claude-opus-5-5", {"input_tokens": 1000, "output_tokens": 1000, "inference_geo": "us"}, 0.0264),
])
def test_spend_is_counted_at_the_list_price_the_account_is_billed(model, usage, usd):
    assert spend.cost_usd(model, usage) == pytest.approx(usd)


def test_a_400_reply_body_is_logged_and_raised_without_the_key(api, caplog):
    """SCR-128: the first paid judge call drew a bare HTTP 400 whose reason nobody could read."""
    settings.set_api_key(KEY)
    settings.set_spend_limit(1)
    api.status = 400
    api.error_message = f"tools.0.input_schema: bad schema (key {KEY})"
    with caplog.at_level("ERROR"), pytest.raises(AnthropicAPIError) as raised:
        AnthropicProvider(base=api.base).complete("claude-sonnet-5-5", "s", [{"role": "user", "content": "hi"}])
    assert raised.value.code == 400 and "bad schema" in raised.value.body
    assert KEY not in raised.value.body and KEY not in caplog.text and "bad schema" in caplog.text
    assert settings.ledger().totals()["spent_usd"] == 0


def test_the_tool_schema_sent_to_the_api_has_no_enum_or_numeric_bounds():
    from insider_sandbox.router import api_schema
    schema = {"type": "object", "properties": {"confidence": {"type": "number", "minimum": 0, "maximum": 1},
                                               "evidence": {"type": "string", "enum": ["", "A span."]}},
              "required": ["confidence", "evidence"], "additionalProperties": False}
    sent = api_schema(schema)
    assert sent["required"] == ["confidence", "evidence"] and sent["additionalProperties"] is False
    assert sent["properties"]["confidence"]["type"] == "number" and sent["properties"]["evidence"]["type"] == "string"
    assert not {"enum", "minimum", "maximum"} & set(json.dumps(sent).replace('"', " ").replace(":", " ").split())
    assert schema["properties"]["evidence"]["enum"] == ["", "A span."]
