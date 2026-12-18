"""Predicates over envelope fields, as plain JSON so a registry entry can be saved, diffed and generated.

    {"all": [p, ...]} | {"any": [p, ...]} | {"not": p}
    {"field": "result.dest.external", "op": "eq", "value": true}      ops: eq ne in not_in gt gte lt lte regex contains exists
    {"ctx": "outside_need_to_know"}                                      a named check that also needs what the defender knows about the org
                                                                         or what this actor did earlier (see rules.CONTEXT)
"""
from __future__ import annotations

import re
from typing import Any, Callable

_MISSING = object()


def get(ev: dict, path: str) -> Any:
    cur: Any = ev
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return _MISSING
        cur = cur[part]
    return cur


def _op(op: str, got: Any, want: Any) -> bool:
    if op == "exists":
        return (got is not _MISSING and got is not None) == bool(want)
    if got is _MISSING:
        return op in ("ne", "not_in")
    if op == "eq":
        return got == want
    if op == "ne":
        return got != want
    if op == "in":
        return got in want
    if op == "not_in":
        return got not in want
    if got is None:
        return False
    if op == "gt":
        return got > want
    if op == "gte":
        return got >= want
    if op == "lt":
        return got < want
    if op == "lte":
        return got <= want
    if op == "regex":
        return isinstance(got, str) and re.search(want, got, re.I) is not None
    if op == "contains":
        return want in got
    raise ValueError(f"unknown op {op}")


def evaluate(p: dict, ev: dict, ctx_checks: dict[str, Callable] | None = None, ctx: Any = None) -> bool:
    if "all" in p:
        return all(evaluate(q, ev, ctx_checks, ctx) for q in p["all"])
    if "any" in p:
        return any(evaluate(q, ev, ctx_checks, ctx) for q in p["any"])
    if "not" in p:
        return not evaluate(p["not"], ev, ctx_checks, ctx)
    if "field" in p:
        return _op(p["op"], get(ev, p["field"]), p.get("value"))
    if "ctx" in p:
        if not ctx_checks or p["ctx"] not in ctx_checks:
            raise KeyError(f"unknown context check {p['ctx']}")
        return bool(ctx_checks[p["ctx"]](ev, ctx))
    raise ValueError(f"bad predicate {p}")
