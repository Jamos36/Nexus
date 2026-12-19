"""Intent: the user asked to see how much each agent uses its model and what load the local LLM puts on this computer, in a Model usage
screen, and why a five-day run on free models showed $17.70 of Spend. Free models (the offline mock, Ollama, a subscription login) count $0."""
import json
import socket
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from conftest import FIXTURES
from runs_support import ATTACKER, attack_scenario, saved_run_with_alerts, start_run, start_server, stop_server, wait_for
from insider_sandbox import usage
from insider_sandbox.bus import Store
from insider_sandbox.router import ModelRouter, Provider

# One agent turn as the user's five-day run recorded it (e_con1's first turn): 1704 tokens in, 46 out.
TURN = {"text": json.dumps({"thought": "routine work", "tool": "messaging.inbox", "args": {}}), "input_tokens": 1704, "output_tokens": 46}
PRICE = {"input": 2, "output": 10}  # the example scenario's table price for its key tier, per million tokens


class Fixed(Provider):
    def complete(self, model, system, messages):
        return dict(TURN)


class Unreachable(Provider):
    def complete(self, model, system, messages):
        raise ConnectionRefusedError("no model server listening")


def ask(router, model, n, who=None):
    return router.complete(model, "You are Dana Cole, a contracts specialist.", [{"role": "user", "content": f"turn {n}"}], who=who)


def test_free_models_count_no_spend_even_when_the_table_prices_them():
    free = ["mock:key", "ollama:qwen3.5:9b", "claudecli:sonnet"]
    router = ModelRouter({p: Fixed() for p in ("mock", "ollama", "claudecli", "anthropic")}, Store(),
                         pricing={m: PRICE for m in [*free, "anthropic:claude-sonnet-5-5"]})
    for i, m in enumerate(free):
        ask(router, m, i)
    assert router.spent == 0
    ask(router, "anthropic:claude-sonnet-5-5", 9)
    assert router.spent == pytest.approx(0.003868)  # 1704 x $2 + 46 x $10 per million tokens: a paid model still counts


def test_each_call_records_who_asked_its_model_tokens_and_time():
    router = ModelRouter({"ollama": Fixed(), "down": Unreachable()}, Store())
    ask(router, "ollama:llama3.2:3b", 1, who="e_con1")
    ask(router, "ollama:llama3.2:3b", 1, who="e_con1")  # the same request again comes from the cache
    with pytest.raises(ConnectionRefusedError):
        ask(router, "down:llama3.2:3b", 2, who="web page writer")
    rows, source = usage.calls_of(router.store)
    assert source == "calls" and len(rows) == 3
    first, cached, failed = rows
    assert (first["who"], first["model"], first["input_tokens"], first["output_tokens"], first["cached"], first["outcome"]) == ("e_con1", "ollama:llama3.2:3b", 1704, 46, 0, "ok")
    assert first["latency_ms"] is not None and first["wall_ts"]
    assert cached["cached"] == 1 and cached["latency_ms"] is None  # no model ran for a cached reply
    assert (failed["who"], failed["outcome"], failed["input_tokens"]) == ("web page writer", "error: ConnectionRefusedError", None)


def test_the_usage_screen_reads_a_run_by_agent_and_helper_with_this_computers_load(tmp_path):
    sc = attack_scenario(1)
    ai = {e["id"] for e in sc["employees"] if e["kind"] == "ai"} - {ATTACKER}  # a scripted attacker follows its steps and calls no model
    srv, port, call, path = start_server(tmp_path, sc)
    try:
        st, r = start_run(call, days=1, spend_cap_usd=50)
        assert st == 200, r
        wait_for(call, r["run_id"], ("stopped",))
        st, d = call("GET", f"/api/runs/{r['run_id']}/usage")
        assert st == 200, d
        assert d["source"] == "calls"
        assert {g["who"] for g in d["by_who"] if g["kind"] == "agent"} == ai
        assert "other" not in d["who_order"]  # every call names who asked
        assert d["totals"]["calls"] == d["run"]["calls"] > 0
        # The example scenario prices its mock tiers at $2 / $10 per million tokens; the mock calls no model, so the run spent nothing.
        assert d["totals"]["spend_usd"] == 0 and d["run"]["spent_usd"] == 0
        assert d["load"]["samples"] >= 1  # this computer was read while the run was live
        st, m = call("GET", "/api/machine")
        assert st == 200 and 0 <= m["cpu_percent"] <= 100 and m["memory"]["total_bytes"] > 0 and "reachable" in m["ollama"]
    finally:
        stop_server(srv)


def test_a_run_saved_on_free_models_before_calls_were_recorded_reads_zero_spend_and_its_agent_turns(tmp_path):
    srv, port, call, path = start_server(tmp_path)
    try:
        saved = saved_run_with_alerts(path)
        folder = path.with_name(path.name + ".runs") / saved["run_id"]
        meta = json.loads((folder / "run.json").read_text(encoding="utf-8"))
        meta["result"]["spent_usd"] = 17.695  # what the user's five-day run on the mock tiers saved before free models counted $0
        (folder / "run.json").write_text(json.dumps(meta), encoding="utf-8")
        db = sqlite3.connect(folder / "run.db")
        db.execute("drop table model_calls")
        db.commit()
        db.close()
        assert call("GET", f"/api/runs/{saved['run_id']}")[1]["spent_usd"] == 0
        st, d = call("GET", f"/api/runs/{saved['run_id']}/usage")
        assert st == 200, d
        assert d["source"] == "trajectories"
        assert {g["who"] for g in d["by_who"]} == saved["ai"] - {ATTACKER}
        assert d["totals"]["input_tokens"] > 0 and d["totals"]["timed_calls"] == 0 and d["timeline"] is None
    finally:
        stop_server(srv)


def test_a_gpu_reading_keeps_its_numbers_and_reads_a_field_the_card_does_not_report_as_none():
    # nvidia-smi on an RTX 4060 laptop GPU, which reports no power draw.
    assert usage.parse_nvidia_smi("0, NVIDIA GeForce RTX 4060, 10, 6461, 8188, 36, [N/A]\n") == [
        {"index": 0, "name": "NVIDIA GeForce RTX 4060", "util_percent": 10.0, "mem_used_mib": 6461.0, "mem_total_mib": 8188.0, "temp_c": 36.0, "power_w": None}]


def test_the_ollama_reading_lists_the_models_it_holds_and_an_unreachable_server_says_so():
    ps = (FIXTURES / "usage" / "ollama_ps.json").read_bytes()  # Ollama 0.40.21's /api/ps holding llama3.2:3b wholly in GPU memory

    class Ollama(BaseHTTPRequestHandler):
        def do_GET(self):
            body = ps if self.path == "/api/ps" else json.dumps({"version": "0.40.21"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Ollama)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        o = usage.ollama(f"http://127.0.0.1:{srv.server_address[1]}")
    finally:
        srv.shutdown()
        srv.server_close()
    assert o["reachable"] and o["version"] == "0.40.21" and o["error"] is None
    assert [(m["name"], m["size_bytes"], m["vram_bytes"], m["gpu_percent"], m["context_length"]) for m in o["models"]] == [("llama3.2:3b", 2561000078, 2561000078, 100, 4096)]
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        closed = s.getsockname()[1]
    down = usage.ollama(f"http://127.0.0.1:{closed}")
    assert not down["reachable"] and down["models"] == [] and f"127.0.0.1:{closed}" in down["error"]
