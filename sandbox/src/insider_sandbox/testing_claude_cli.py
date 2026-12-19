"""TESTING ONLY, experimental: runs the attacker and judge through the official `claude -p` command under the user's own Claude login.

Chosen by the captain knowing Anthropic's terms restrict subscription logins to Claude Code and Claude apps, so this may stop working or be
refused, and it counts against the plan's 5-hour limit. No key is read or copied: the Claude Code program itself holds the login. Delete this
file with the lines marked `TESTING-CLAUDE` (extended.md, "Removing the Claude testing path").
"""
from __future__ import annotations

import json
import shutil
import subprocess

from .router import Provider

MODELS = {"attacker": "claudecli:sonnet", "judge": "claudecli:opus"}


class ClaudeCLIProvider(Provider):
    def __init__(self, timeout: float = 600.0, command: str | None = None):
        self.timeout, self.command = timeout, command

    def complete(self, model, system, messages, schema=None):
        exe = self.command or shutil.which("claude")
        if not exe:
            raise RuntimeError("the claude command is not installed or not on PATH; install Claude Code and sign in with: claude")
        if schema is not None:
            system += "\nReply with only one JSON object that matches this JSON Schema, and no other text:\n" + json.dumps(schema)
        prompt = messages[-1]["content"] if len(messages) == 1 else "\n\n".join(f"{m['role'].capitalize()}: {m['content']}" for m in messages) + "\n\nAssistant:"
        # No tools and no saved session: the model only answers text, and nothing of the run is kept in Claude Code's history.
        cmd = [exe, "-p", "--model", model, "--system-prompt", system, "--tools", "", "--output-format", "json", "--no-session-persistence"]
        p = subprocess.run(cmd, input=prompt, capture_output=True, text=True, encoding="utf-8", timeout=self.timeout)
        if p.returncode != 0:
            raise RuntimeError(f"claude -p failed ({p.returncode}): {(p.stderr or p.stdout)[:500]}")
        d = json.loads(p.stdout)
        if d.get("is_error"):
            raise RuntimeError(f"claude -p reported an error: {str(d.get('result'))[:500]}")
        u = d.get("usage", {})
        return {"text": d["result"], "input_tokens": u.get("input_tokens", 0) + u.get("cache_read_input_tokens", 0), "output_tokens": u.get("output_tokens", 0)}
