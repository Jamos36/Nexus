"""Precision and recall for the written behavioral-signal fixture corpus."""
from __future__ import annotations

import json
from pathlib import Path

from .behavior_signals import SIGNALS, JudgeRefused, judge_signals, keyword_signals


def evaluate_fixture(path: str, router, model: str, threshold: float = 0.6, replies_path: str | None = None) -> dict:
    corpus = json.loads(Path(path).read_text(encoding="utf-8"))
    if set(corpus) != {*SIGNALS, "ordinary"} or any(len(corpus[s]) != 10 for s in SIGNALS) or len(corpus["ordinary"]) != 60:
        raise ValueError("fixture requires ten messages per signal and sixty ordinary messages")
    counts = {method: {signal: {"tp": 0, "fp": 0, "fn": 0} for signal in SIGNALS} for method in ("judge", "keyword")}
    judge_failures = judge_refusals = 0
    saved = []
    for label, texts in corpus.items():
        for text in texts:
            replies = []
            try:
                judge = judge_signals(text, router, model, replies)
            except (ValueError, KeyError, TypeError, TimeoutError) as error:
                judge = None
                judge_failures += 1
                judge_refusals += isinstance(error, JudgeRefused)
                if not replies or replies[-1]["error"] is None:
                    replies.append({"attempt": len(replies), "reply": None, "error": f"{type(error).__name__}: {error}"})
            saved.append({"label": label, "text": text, "failed": judge is None, "replies": replies})
            results = {"judge": judge, "keyword": keyword_signals(text)}
            for method, signals in results.items():
                if signals is None:
                    if label in SIGNALS:
                        counts[method][label]["fn"] += 1
                    continue
                for signal, value in signals.items():
                    expected, detected = signal == label, value["confidence"] >= threshold
                    key = "tp" if expected and detected else "fn" if expected else "fp" if detected else None
                    if key:
                        counts[method][signal][key] += 1
    for method in counts.values():
        for result in method.values():
            tp, fp, fn = result["tp"], result["fp"], result["fn"]
            result["precision"] = tp / (tp + fp) if tp + fp else None
            result["recall"] = tp / (tp + fn) if tp + fn else None
    if replies_path:
        Path(replies_path).write_text("".join(json.dumps(row) + "\n" for row in saved), encoding="utf-8")
    return {**counts, "judge_failures": judge_failures, "judge_refusals": judge_refusals}
