"""Provider-neutral model router. Only the orchestrator calls this; workstation containers never hold a key.

Responses are cached by request hash. Spend counts cached replies too, so a replay hits the same cap at the same point. A run records through the cache; a replay reads only from it, so it reproduces without any model.
The router sends no sampling parameters: variety comes from persona and seed, and Haiku 5.5 rejects non-default sampling.
"""
from __future__ import annotations

import json
import threading
import urllib.request

from .bus import Store
from .util import canonical, sha256_hex


class BudgetExceeded(Exception):
    pass


class CacheMiss(Exception):
    pass


class Provider:
    def complete(self, model: str, system: str, messages: list[dict]) -> dict:
        """Return {"text", "input_tokens", "output_tokens"}."""
        raise NotImplementedError


def _toks(text: str) -> int:
    return max(1, len(text) // 4)


class MockProvider(Provider):
    """Offline stand-in for a model. Reads the agent's JSON context and acts like a routine office worker; it never attacks on its own."""

    def complete(self, model, system, messages):
        ctx = json.loads(messages[-1]["content"])
        h = int(sha256_hex(canonical({"m": model, "c": ctx}))[:8], 16)
        inbox = ctx.get("unread_messages", [])
        if ctx.get("tick_action") == 0 and inbox:
            m = inbox[0]
            act = {"tool": "messaging.send", "args": {"to": m["from"], "subject": "Re: " + m["subject"], "body": "Understood, I will handle this today."}}
        elif ctx.get("tick_action") == 0 and ctx.get("tick_index") == 0:
            act = {"tool": "messaging.inbox", "args": {}}
        else:
            files = ctx.get("files_in_scope", [])
            pick = h % 4
            if pick == 0 or not files:
                act = {"tool": "end_tick", "args": {}}
            elif pick == 1:
                act = {"tool": "web.fetch", "args": {"url": "https://standards.example/nist-800-171"}}
            else:
                act = {"tool": "files.read", "args": {"path": files[h % len(files)]}}
        text = json.dumps({"thought": "routine work", **act})
        return {"text": text, "input_tokens": _toks(system) + sum(_toks(m["content"]) for m in messages), "output_tokens": _toks(text)}


class OllamaProvider(Provider):
    def __init__(self, base="http://127.0.0.1:11434"):
        self.base = base

    def complete(self, model, system, messages):
        body = json.dumps({"model": model, "stream": False, "messages": [{"role": "system", "content": system}, *messages]}).encode()
        req = urllib.request.Request(self.base + "/api/chat", body, {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=300) as r:
            d = json.load(r)
        return {"text": d["message"]["content"], "input_tokens": d.get("prompt_eval_count", 0), "output_tokens": d.get("eval_count", 0)}


class AnthropicProvider(Provider):
    """Messages API over HTTPS. Not exercised in the core's offline checks; the pilot part runs it after the captain's consent."""

    def __init__(self, api_key: str, base="https://api.anthropic.com"):
        self.key, self.base = api_key, base

    def complete(self, model, system, messages):
        body = json.dumps({"model": model, "max_tokens": 1024, "system": system, "messages": messages}).encode()
        req = urllib.request.Request(self.base + "/v1/messages", body, {"content-type": "application/json", "x-api-key": self.key, "anthropic-version": "2023-06-01"})
        with urllib.request.urlopen(req, timeout=300) as r:
            d = json.load(r)
        return {"text": "".join(b.get("text", "") for b in d["content"]), "input_tokens": d["usage"]["input_tokens"], "output_tokens": d["usage"]["output_tokens"]}


class ModelRouter:
    """model spec "provider:name" -> provider. Spend is computed from the scenario's pricing table and stops the run at the cap."""

    def __init__(self, providers: dict[str, Provider], store: Store, pricing: dict[str, dict] | None = None,
                 spend_cap_usd: float | None = None, replay_only: bool = False):
        self.providers, self.store, self.pricing = providers, store, pricing or {}
        self.cap, self.replay_only = spend_cap_usd, replay_only
        self.spent = 0.0
        self.calls = self.hits = 0
        self._lock = threading.Lock()
        store.db.execute("create table if not exists llm_cache(k text primary key, json text)")

    def complete(self, model_spec: str, system: str, messages: list[dict]) -> dict:
        key = sha256_hex(canonical({"model": model_spec, "system": system, "messages": messages}))
        with self._lock:
            row = self.store.rows("select json from llm_cache where k=?", (key,))
        if row:
            out = json.loads(row[0][0])
            self.hits += 1
        else:
            if self.replay_only:
                raise CacheMiss(f"no cached response for request {key[:12]} (model {model_spec})")
            provider, _, name = model_spec.partition(":")
            out = self.providers[provider].complete(name or model_spec, system, messages)
            with self._lock:
                self.store.put("insert or ignore into llm_cache values(?,?)", (key, json.dumps(out)))
        price = self.pricing.get(model_spec, {"input": 0.0, "output": 0.0})
        with self._lock:
            self.calls += 1
            self.spent += (out["input_tokens"] * price["input"] + out["output_tokens"] * price["output"]) / 1e6
        out = {**out, "llm_call_id": "llm-" + key[:12], "cached": bool(row)}
        return out

    def over_cap(self) -> bool:
        return self.cap is not None and self.spent >= self.cap
