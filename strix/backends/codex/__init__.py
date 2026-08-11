"""Codex native backend for Strix.

Instead of calling LLM APIs directly, this backend starts the normal Strix
sandbox and spawns the ``codex`` CLI (from ``npm i -g @openai/codex``) with
an MCP server bridged into it. Codex itself becomes the pentesting agent,
authenticated via the host's existing ``codex`` CLI login — no
OPENAI_API_KEY required.

Reuses the claude-code backend's MCP bridge, system prompt builder, markdown
report writer, and run-history store (``strix.backends.claude_code``) since
none of those are Claude-specific — only the CLI invocation differs.
"""

from .backend import run_codex_scan


__all__ = ["run_codex_scan"]
