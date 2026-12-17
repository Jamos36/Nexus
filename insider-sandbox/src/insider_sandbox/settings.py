"""The sandbox user's own settings: the Anthropic API key the AI agents' paid calls use, and the most the sandbox may spend with it.

Both live in one file per user, outside every checkout and run folder, so a key never reaches git, a run database or an event.
Paid calls stay off until both are set. INSIDER_SANDBOX_HOME moves the folder; the spend ledger (`spend.db`) sits beside the file.
"""
from __future__ import annotations

import json
import math
import os
import sys
from pathlib import Path

from .spend import Ledger, PaidCallsOff

KEY_PREFIX = "sk-ant-"
MODEL_BACKENDS = ("local", "claude")  # TESTING-CLAUDE: shipped, this is ("local",)


class SettingsError(ValueError):
    pass


def home() -> Path:
    if os.environ.get("INSIDER_SANDBOX_HOME"):
        return Path(os.environ["INSIDER_SANDBOX_HOME"])
    if sys.platform == "win32" and os.environ.get("APPDATA"):
        return Path(os.environ["APPDATA"]) / "insider-sandbox"
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "insider-sandbox"


def settings_path() -> Path:
    return home() / "settings.json"


def ledger_path() -> Path:
    return home() / "spend.db"


def load() -> dict:
    p = settings_path()
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def _save(data: dict) -> None:
    p = settings_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
    if os.name == "posix":
        os.chmod(tmp, 0o600)  # the key is a secret; on Windows the per-user profile folder already keeps other accounts out
    os.replace(tmp, p)


def set_api_key(key: str) -> None:
    key = key.strip()
    if not key.startswith(KEY_PREFIX) or any(c.isspace() for c in key) or len(key) < len(KEY_PREFIX) + 8:
        raise SettingsError(f"that is not an Anthropic API key; keys start with {KEY_PREFIX} and have no spaces")
    _save({**load(), "anthropic_api_key": key})


def clear_api_key() -> None:
    data = load()
    data.pop("anthropic_api_key", None)
    _save(data)


def api_key() -> str | None:
    return load().get("anthropic_api_key")


def set_spend_limit(usd: float) -> None:
    usd = float(usd)
    if not math.isfinite(usd) or usd < 0:
        raise SettingsError("the spend limit is an amount in US dollars, zero or more")
    _save({**load(), "spend_limit_usd": usd})


def spend_limit() -> float | None:
    return load().get("spend_limit_usd")


def set_model_backend(name: str) -> None:
    if name not in MODEL_BACKENDS:
        raise SettingsError(f"the model backend is one of {', '.join(MODEL_BACKENDS)}")
    _save({**load(), "model_backend": name})


def model_backend() -> str:
    return load().get("model_backend", "local")


def set_local_model(name: str) -> None:
    name = name.strip()
    if not name or any(c.isspace() for c in name):
        raise SettingsError("a local model is an Ollama model name such as llama3.3, with no spaces")
    _save({**load(), "local_model": name})


def local_model() -> str | None:
    return load().get("local_model")


def masked(key: str | None) -> str | None:
    return None if not key else f"{key[:len(KEY_PREFIX)]}...{key[-4:]}"


def ledger() -> Ledger:
    limit = spend_limit()
    if limit is None:
        raise PaidCallsOff("no spend limit is set, so paid calls are off; run: insider-sandbox settings spend-limit <US dollars>")
    return Ledger(ledger_path(), limit)


def summary() -> dict:
    """What `settings show` prints. The key appears only masked."""
    key, limit = api_key(), spend_limit()
    out = {"settings_file": str(settings_path()), "api_key": masked(key), "spend_limit_usd": limit,
           "model_backend": model_backend(), "local_model": local_model()}
    if limit is not None:
        out.update({k: v for k, v in Ledger(ledger_path(), limit).totals().items() if k != "limit_usd"})
    missing = [n for n, v in (("an API key", key), ("a spend limit", limit)) if v is None]
    out["paid_calls"] = f"off until {' and '.join(missing)} {'is' if len(missing) == 1 else 'are'} set" if missing else "on"
    return out
