"""Claude Code native backend for Strix.

Instead of calling LLM APIs directly, this backend starts the normal Strix
sandbox and spawns the ``claude`` CLI with an MCP server bridged into it.
Claude Code itself becomes the pentesting agent, authenticated via the
host's existing ``claude`` CLI login — no ANTHROPIC_API_KEY required.
"""

from .backend import run_claude_code_scan


__all__ = ["run_claude_code_scan"]
