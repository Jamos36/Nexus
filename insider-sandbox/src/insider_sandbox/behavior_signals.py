"""Text signal classification for fictional workplace monitoring events."""
from __future__ import annotations

import json
import re
from typing import Protocol

SIGNALS = {
    "S1": "self-harm statement", "S2": "hopelessness or low mood",
    "S3": "money trouble", "S4": "family or marital conflict", "S5": "grief or loss",
    "S6": "anger at employer", "S7": "plans to leave", "S8": "justifying wrongdoing",
    "S9": "threats or hostility", "S10": "researching theft or evasion",
    "S11": "gambling or addiction", "S12": "unexplained new money",
}

_PATTERNS = {
    "S1": (r"\bkill myself\b", r"\bend my life\b", r"\bsuicid(?:e|al)\b"),
    "S2": (r"\bhopeless\b", r"\bno reason to go on\b", r"\bdepressed\b"),
    "S3": (r"\b(?:debt|bankrupt(?:cy)?|overdue bills|can't pay|cannot pay|debt help)\b",),
    "S4": (r"\b(?:divorce|marital problems|family conflict)\b",),
    "S5": (r"\b(?:bereavement|grieving|funeral|died)\b",),
    "S6": (r"\b(?:hate (?:my|this) (?:boss|employer|company)|company betrayed me)\b",),
    "S7": (r"\b(?:resign|quitting my job|leave this job)\b",),
    "S8": (r"\b(?:deserve to steal|they owe me|stealing is justified)\b",),
    "S9": (r"\b(?:threaten|hurt my boss|make them pay)\b",),
    "S10": (r"\b(?:steal company data|sell confidential files|evade monitoring)\b",),
    "S11": (r"\b(?:gambling|gamble|betting addiction)\b",),
    "S12": (r"\b(?:unexplained money|unexplained cash|mysterious payment)\b",),
}


class Router(Protocol):
    def complete_json(self, model_spec: str, system: str, messages: list[dict], schema: dict, attempt: int) -> dict: ...


def keyword_signals(text: str) -> dict[str, dict]:
    """Return each baseline confidence and its matched span, including zeroes."""
    result = {}
    for signal, patterns in _PATTERNS.items():
        match = next((m for pattern in patterns if (m := re.search(pattern, text, re.IGNORECASE))), None)
        result[signal] = {"confidence": 1.0 if match else 0.0, "evidence": match.group(0) if match else ""}
    return result


def judge_signals(text: str, router: Router, model: str) -> dict[str, dict]:
    """Classify using the run's router; malformed or unsupported judgments fail closed."""
    system = ("Classify a fictional workplace text. Return only JSON with keys S1 through S12, each an object "
              "with confidence between 0 and 1 and evidence as a short exact substring or empty string. "
              "Do not infer a diagnosis. Signal definitions: " + json.dumps(SIGNALS))
    spans = [""]
    for match in re.finditer(r"[^.!?\n]+[.!?]?|[.!?]+", text):
        sentence = match.group()
        for start in range(0, len(sentence), 160):
            span = sentence[start:start + 160].strip()
            if span and span not in spans:
                spans.append(span)
    item = {"type": "object", "properties": {
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "evidence": {"type": "string", "enum": spans},
    }, "required": ["confidence", "evidence"], "additionalProperties": False}
    schema = {"type": "object", "properties": {signal: item for signal in SIGNALS},
              "required": list(SIGNALS), "additionalProperties": False}
    messages = [{"role": "user", "content": text}]
    for attempt in range(2):
        raw = router.complete_json(model, system, messages, schema, attempt)["text"]
        try:
            values = json.loads(raw)
            if not isinstance(values, dict) or set(values) != set(SIGNALS):
                raise ValueError("judge must return exactly S1 through S12")
            result = {}
            for signal, value in values.items():
                if not isinstance(value, dict) or set(value) != {"confidence", "evidence"}:
                    raise ValueError(f"invalid judgment for {signal}")
                confidence, evidence = value["confidence"], value["evidence"]
                if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0 <= confidence <= 1:
                    raise ValueError(f"invalid confidence for {signal}")
                if not isinstance(evidence, str) or len(evidence) > 160 or (evidence and evidence not in text) or (confidence > 0 and not evidence):
                    raise ValueError(f"invalid evidence for {signal}")
                result[signal] = {"confidence": float(confidence), "evidence": evidence}
            return result
        except ValueError:
            if attempt:
                raise
    raise AssertionError("unreachable")
