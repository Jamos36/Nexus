"""Input contract for per-person deviations supplied by the behavior profiler."""
from __future__ import annotations

import math
from typing import Mapping, Protocol, Sequence, TypedDict


class Deviation(TypedDict):
    dimension: str
    score: float
    explanation: str
    evidence_event_ids: list[str]


class DriftInput(Protocol):
    def deviations(self, person: str, day: str) -> Sequence[Deviation] | None:
        """Return deviations for a person and ISO simulated date, or None when unavailable."""
        ...


def read_deviations(source: DriftInput, person: str, day: str) -> list[Deviation] | None:
    """Validate the provider boundary without deriving a baseline in this package."""
    values = source.deviations(person, day)
    if values is None:
        return None
    result = []
    for value in values:
        if not isinstance(value, Mapping) or set(value) != {"dimension", "score", "explanation", "evidence_event_ids"}:
            raise ValueError("invalid drift deviation fields")
        score = value["score"]
        if (not isinstance(value["dimension"], str) or not value["dimension"] or
                isinstance(score, bool) or not isinstance(score, (float, int)) or not math.isfinite(score) or
                not isinstance(value["explanation"], str) or not value["explanation"] or
                not isinstance(value["evidence_event_ids"], list) or
                not all(isinstance(item, str) and item for item in value["evidence_event_ids"])):
            raise ValueError("invalid drift deviation values")
        result.append({"dimension": value["dimension"], "score": float(score),
                       "explanation": value["explanation"], "evidence_event_ids": list(value["evidence_event_ids"])})
    return result
