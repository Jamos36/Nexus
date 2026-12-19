"""What paid model calls cost, and the ledger that keeps them under the sandbox user's spend limit.

Before a paid call is sent, it reserves the most it could cost: every byte of its text counted as one input token (a token never
covers less than one byte), the reply's whole max_tokens as output, at the model's list price with the US-inference uplift. The ledger
refuses the reservation when it, everything already spent and every call still in flight would together pass the limit, so the limit
holds even if every reply runs to its cap. When the reply arrives, its reported usage replaces the reservation.

The ledger is one SQLite file in the settings folder, shared by every run and process on the machine, so the limit covers all runs
together. Amounts are whole micro-dollars, rounded up, so sums are exact and never under-count.
"""
from __future__ import annotations

import math
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

# Anthropic list prices in USD per million tokens, from platform.claude.com/docs/en/about-claude/pricing (read 2026-12-16).
# A model missing here cannot be priced, so the sandbox refuses to call it rather than count it as free.
PRICES: dict[str, dict] = {
    "claude-fable-5-2": {"input": 8.0, "output": 40.0, "cache_read": 0.20},
    "claude-mythos-5-2": {"input": 8.0, "output": 40.0, "cache_read": 0.20},
    "claude-fable-5-1": {"input": 10.0, "output": 50.0, "cache_read": 0.25},
    "claude-mythos-5-1": {"input": 10.0, "output": 50.0, "cache_read": 0.25},
    "claude-fable-5": {"input": 10.0, "output": 50.0, "cache_read": 1.0},
    "claude-mythos-5": {"input": 10.0, "output": 50.0, "cache_read": 1.0},
    "claude-opus-5-5": {"input": 4.0, "output": 20.0, "cache_read": 0.20},
    "claude-opus-5": {"input": 5.0, "output": 25.0, "cache_read": 0.50},
    "claude-opus-4-8": {"input": 5.0, "output": 25.0, "cache_read": 0.50},
    "claude-opus-4-7": {"input": 5.0, "output": 25.0, "cache_read": 0.50},
    "claude-opus-4-6": {"input": 5.0, "output": 25.0, "cache_read": 0.50},
    "claude-sonnet-5-5": {"input": 2.0, "output": 10.0, "cache_read": 0.10},
    "claude-sonnet-5": {"input": 2.0, "output": 10.0, "cache_read": 0.20},
    "claude-sonnet-4-6": {"input": 3.0, "output": 15.0, "cache_read": 0.30},
    # Haiku 5.5 bills the whole request at higher prices once its prompt (input plus cache reads and writes) passes 100,000 tokens.
    "claude-haiku-5-5": {"input": 0.10, "output": 0.50, "cache_read": 0.01,
                         "long": {"above": 100_000, "input": 0.50, "output": 2.50, "cache_read": 0.05}},
    "claude-haiku-4-5": {"input": 1.0, "output": 5.0, "cache_read": 0.10},
}
US_INFERENCE_UPLIFT = 1.1  # inference_geo "us" multiplies every token price
CACHE_WRITE_MAX = 2.0  # cache writes cost 1.25x (5 minutes) or 2x (1 hour) input; usage totals do not say which, so count 2x
REQUEST_FRAME_TOKENS = 512  # role markers and other framing the API adds around a request's text
MESSAGE_FRAME_TOKENS = 16


class PaidCallRefused(Exception):
    """A paid call was not sent."""


class SpendLimitReached(PaidCallRefused):
    """The call could push spending past the user's limit."""


class PaidCallsOff(PaidCallRefused):
    """Paid calls are not set up: no key, no spend limit, or a model with no known price."""


def _micro(usd: float) -> int:
    return math.ceil(round(usd * 1e6, 6))


def _rates(model: str, prompt_tokens: int) -> dict:
    p = PRICES.get(model)
    if p is None:
        raise PaidCallsOff(f"no list price is known for model {model!r}, so its spending cannot be counted; known: {', '.join(sorted(PRICES))}")
    long = p.get("long")
    return long if long and prompt_tokens > long["above"] else p


def input_bound(system: str, messages: list[dict]) -> int:
    """The most input tokens a request can be billed for."""
    def size(c) -> int:
        return len((c if isinstance(c, str) else repr(c)).encode("utf-8"))
    return size(system) + REQUEST_FRAME_TOKENS + sum(size(m["content"]) + MESSAGE_FRAME_TOKENS for m in messages)


def worst_case_usd(model: str, system: str, messages: list[dict], max_tokens: int) -> float:
    n = input_bound(system, messages)
    r = _rates(model, n)
    return US_INFERENCE_UPLIFT * (n * r["input"] + max_tokens * r["output"]) / 1e6


def cost_usd(model: str, usage: dict) -> float:
    """What a reply's usage costs at list price."""
    inp, out = usage.get("input_tokens") or 0, usage.get("output_tokens") or 0
    cw, cr = usage.get("cache_creation_input_tokens") or 0, usage.get("cache_read_input_tokens") or 0
    r = _rates(model, inp + cw + cr)
    usd = (inp * r["input"] + cw * CACHE_WRITE_MAX * r["input"] + cr * r["cache_read"] + out * r["output"]) / 1e6
    return usd * US_INFERENCE_UPLIFT if usage.get("inference_geo") == "us" else usd


class Ledger:
    def __init__(self, path: str | Path, limit_usd: float):
        self.path, self.limit_usd = Path(path), limit_usd
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._db()) as db:
            db.execute("create table if not exists calls(id integer primary key, at text not null, model text not null, reserved_musd integer not null,"
                       " charged_musd integer, input_tokens integer, output_tokens integer, outcome text not null)")

    def _db(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=60, isolation_level=None)

    @staticmethod
    def _committed(db) -> int:
        """Spent plus in flight: a call with no settled charge still counts at its reservation."""
        return db.execute("select coalesce(sum(coalesce(charged_musd, reserved_musd)), 0) from calls").fetchone()[0]

    def reserve(self, model: str, usd: float) -> int:
        need, limit = _micro(usd), round(self.limit_usd * 1e6)
        with closing(self._db()) as db:
            db.execute("begin immediate")  # one writer at a time across threads and processes, so two calls cannot both take the last dollars
            try:
                used = self._committed(db)
                if used + need > limit:
                    raise SpendLimitReached(f"a {model} call could cost up to ${need / 1e6:.4f}, and ${used / 1e6:.4f} of the ${self.limit_usd:.2f} "
                                            "spend limit is already spent or in flight; raise the limit to go on")
                call = db.execute("insert into calls(at, model, reserved_musd, outcome) values(?,?,?, 'in flight')",
                                  (datetime.now(timezone.utc).isoformat(timespec="seconds"), model, need)).lastrowid
                db.execute("commit")
                return call
            except BaseException:
                db.execute("rollback")
                raise

    def settle(self, call: int, usd: float, outcome: str, usage: dict | None = None) -> None:
        usage = usage or {}
        with closing(self._db()) as db:
            db.execute("update calls set charged_musd=?, input_tokens=?, output_tokens=?, outcome=? where id=?",
                       (_micro(usd), usage.get("input_tokens"), usage.get("output_tokens"), outcome, call))

    def totals(self) -> dict:
        with closing(self._db()) as db:
            spent = db.execute("select coalesce(sum(charged_musd), 0) from calls where charged_musd is not null").fetchone()[0]
            flight = db.execute("select coalesce(sum(reserved_musd), 0) from calls where charged_musd is null").fetchone()[0]
            calls = db.execute("select count(*) from calls").fetchone()[0]
        return {"limit_usd": self.limit_usd, "spent_usd": spent / 1e6, "in_flight_usd": flight / 1e6,
                "remaining_usd": max(0, round(self.limit_usd * 1e6) - spent - flight) / 1e6, "paid_calls": calls}
