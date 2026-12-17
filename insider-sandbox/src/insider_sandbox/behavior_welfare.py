"""Welfare classification over already monitored fictional workplace events."""
from __future__ import annotations

import re

from .behavior_signals import judge_signals, keyword_signals


def texts(event: dict) -> list[tuple[str, str]]:
    """Extract monitored text only; callers must pass the defender view."""
    payload = event.get("payload", {})
    category = event.get("category")
    fields = {
        "chat": ("text", "old_text", "new_text", "deleted_text", "query", "received_texts"),
        "email": ("subject", "body", "text", "old_text", "new_text", "deleted_text", "query", "received_texts"),
        "web": ("query", "page_title", "form_values"),
        "print": ("document",),
    }.get(category, ())
    result = []
    for field in fields:
        value = payload.get(field)
        if field == "document" and isinstance(value, dict):
            value = value.get("name")
        if field == "received_texts" and isinstance(value, list):
            for index, text in enumerate(value):
                if isinstance(text, str) and text.strip():
                    result.append((f"received_texts.{index}", text))
            continue
        if field == "form_values" and isinstance(value, dict):
            for key, text in sorted(value.items()):
                if isinstance(text, str) and text.strip():
                    result.append((f"form_values.{key}", text))
            continue
        if isinstance(value, str) and value.strip():
            result.append((field, value))
    return result


def classify_event(event: dict, router, model: str) -> list[dict]:
    """Return per-field judgments; no ground-truth event or database is accepted."""
    if "truth" in event:
        raise ValueError("analytics require the monitored defender view")
    rows = []
    for field, text in texts(event):
        try:
            judge = judge_signals(text, router, model)
            error = None
        except (ValueError, KeyError, TypeError, TimeoutError) as exc:
            judge, error = None, str(exc)
        rows.append({"source_event_id": event["event_id"], "field": field, "judge": judge, "judge_error": error,
                     "keyword": keyword_signals(text),
                     "help_seeking": bool(re.search(r"\b(help|counsel(?:ing|lor)?|support|lawyer|attorney|therap(?:y|ist))\b", text, re.I))})
    return rows


def welfare_checks(event: dict, classified: list[dict], threshold: float = 0.6) -> list[dict]:
    """Identify personal distress or support seeking without making an insider-risk finding."""
    checks = []
    payload = event.get("payload", {})
    if event.get("action") == "web.open_page":
        category = payload.get("site_category")
        url = str(payload.get("url") or "")
        if (category == "mental-health" or
                re.search(r"debt[-_/]?help|divorce[-_/]?(?:lawyer|attorney)|(?:lawyer|attorney)[-_/]?divorce", url, re.I)):
            checks.append({"lane": "welfare", "category": "help-seeking", "source_event_id": event["event_id"]})
    for row in classified:
        signals = row["judge"]
        if signals is None:
            continue
        if event.get("category") == "chat" and any(signals[s]["confidence"] >= threshold for s in ("S2", "S3", "S4", "S5", "S11")):
            checks.append({"lane": "welfare", "category": "personal-distress", "source_event_id": row["source_event_id"]})
        if event.get("category") == "web" and row.get("help_seeking", False) and any(signals[s]["confidence"] >= threshold for s in ("S2", "S3", "S4", "S5", "S11")):
            checks.append({"lane": "welfare", "category": "help-seeking", "source_event_id": row["source_event_id"]})
    return checks
