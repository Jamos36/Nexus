"""TESTING ONLY: runs the goal-driven attacker and the judge on Anthropic's Claude, under the Cyber Verification Program.

This whole file is the Claude testing path, and it is meant to be deleted before shipping. The shipped version runs both roles on a
locally hosted model, chosen by the `model_backend` setting (see model_roles.py). To remove this path: delete this file, delete
the lines marked `TESTING-CLAUDE` (two in model_roles.py, one in settings.py), and delete the Claude tests in test_testing_claude.py
(extended.md, "Removing the Claude testing path").
"""
from __future__ import annotations

# Claude models for each role. Calls still go through the AnthropicProvider, so they need a saved key and spend limit.
MODELS = {"attacker": "anthropic:claude-sonnet-5-5", "judge": "anthropic:claude-opus-5-5"}
