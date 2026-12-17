"""Models reached through Pydantic AI: Ollama on this computer, or any OpenAI-compatible endpoint (base URL, model name, optional key).

Neither costs money through this sandbox: the router counts Ollama at zero, an endpoint at the scenario table's price when it gives one
(an endpoint may be a paid service) and zero otherwise, and the Anthropic spend ledger is never touched. pydantic_ai is an optional install (`pip install -e .[models]`); it is imported when a call is made.
"""
from __future__ import annotations

import json
import os

from . import settings
from .router import Provider


class ModelsNotInstalled(RuntimeError):
    pass


def _import() -> dict:
    os.environ.setdefault("PYDANTIC_AI_NO_BANNER", "1")  # the startup banner and daily update check are noise in a run's log
    os.environ.setdefault("PYDANTIC_AI_NO_VERSION_CHECK", "1")
    try:
        from pydantic_ai import Agent
        from pydantic_ai.messages import ModelRequest, ModelResponse, TextPart, UserPromptPart
        from pydantic_ai.models.openai import OpenAIChatModel
        from pydantic_ai.providers.ollama import OllamaProvider
        from pydantic_ai.providers.openai import OpenAIProvider
    except ImportError as e:
        raise ModelsNotInstalled("Pydantic AI is not installed; run: pip install -e .[models]") from e
    return {"Agent": Agent, "ModelRequest": ModelRequest, "ModelResponse": ModelResponse, "TextPart": TextPart, "UserPromptPart": UserPromptPart,
            "OpenAIChatModel": OpenAIChatModel, "OllamaProvider": OllamaProvider, "OpenAIProvider": OpenAIProvider}


def ollama_openai_url(base: str) -> str:
    return base.rstrip("/") + "/v1"


class PydanticAIProvider(Provider):
    """kind "ollama" reads the Ollama address from settings; kind "openai" reads the saved OpenAI-compatible endpoint. Both at call time."""

    def __init__(self, kind: str, timeout: float = 300.0):
        if kind not in ("ollama", "openai"):
            raise ValueError("kind is ollama or openai")
        self.kind, self.timeout = kind, timeout

    def _model(self, name: str, m: dict):
        if self.kind == "ollama":
            return m["OpenAIChatModel"](name, provider=m["OllamaProvider"](base_url=ollama_openai_url(settings.ollama_url())))
        ep = settings.endpoint()
        if not ep:
            raise settings.SettingsError("no OpenAI-compatible endpoint is saved; set one in the UI's model settings or run: insider-sandbox settings endpoint")
        # The client needs a non-empty key string; local and office gateways that want none ignore it.
        return m["OpenAIChatModel"](name or ep["model"], provider=m["OpenAIProvider"](base_url=ep["base_url"], api_key=ep.get("api_key") or "none"))

    def complete(self, model, system, messages, schema=None):
        m = _import()
        if schema is not None:
            # The caller validates the reply and retries once, so the schema travels in words and works on any endpoint.
            system += "\nReply with only one JSON object that matches this JSON Schema, and no other text:\n" + json.dumps(schema)
        if not messages or messages[-1]["role"] != "user":
            raise ValueError("the last message must be from the user")
        history = [m["ModelRequest"](parts=[m["UserPromptPart"](content=x["content"])]) if x["role"] == "user"
                   else m["ModelResponse"](parts=[m["TextPart"](content=x["content"])]) for x in messages[:-1]]
        agent = m["Agent"](self._model(model, m), instructions=system)
        result = agent.run_sync(messages[-1]["content"], message_history=history, timeout=self.timeout)
        u = result.usage
        return {"text": result.output if isinstance(result.output, str) else json.dumps(result.output),
                "input_tokens": u.input_tokens or 0, "output_tokens": u.output_tokens or 0}
