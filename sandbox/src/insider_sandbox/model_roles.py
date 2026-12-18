"""Which model the goal-driven attacker and the judge run on, chosen by one setting: `model_backend`.

"local" (the default, and the shipped path) runs both on the locally hosted model named by the `local_model` setting, through Ollama;
with none named, each keeps the model its scenario or caller gave. "claude" is a testing path kept in testing_claude.py.
"""
from __future__ import annotations

from . import settings

ROLES = ("attacker", "judge")


def resolve(role: str, spec: str) -> str:
    """The model spec `role` uses now; `spec` is what the scenario or caller asked for, kept unless a backend overrides it."""
    if role not in ROLES:
        raise ValueError(f"unknown model role {role!r}; roles are {', '.join(ROLES)}")
    if settings.model_backend() == "claude":
        from . import testing_claude  # TESTING-CLAUDE
        return testing_claude.MODELS[role]  # TESTING-CLAUDE
    if settings.model_backend() == "claude-cli":  # TESTING-CLAUDE
        from . import testing_claude_cli  # TESTING-CLAUDE
        return testing_claude_cli.MODELS[role]  # TESTING-CLAUDE
    if settings.model_backend() == "endpoint":
        ep = settings.endpoint()
        return f"openai:{ep['model']}" if ep else spec
    local = settings.local_model()
    return f"ollama:{local}" if local else spec
