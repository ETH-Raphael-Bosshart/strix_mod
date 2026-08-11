"""SSLyze plugin for fast programmatic TLS scanning."""

from __future__ import annotations

import shlex
from typing import Any

from mcp.types import Tool

from strix.plugins.base import BasePlugin


class SSLyzePlugin(BasePlugin):
    name = "sslyze"
    category = "traffic"

    def dockerfile_snippet(self) -> str:
        return "RUN pip install --break-system-packages sslyze"

    def register_tools(self) -> list[Tool]:
        return [
            Tool(
                name="sslyze_scan",
                description=(
                    "Fast TLS scan with Mozilla compliance check (modern/intermediate/old)."
                ),
                inputSchema={
                    "type": "object",
                    "properties": {
                        "target": {"type": "string"},
                        "mozilla_config": {
                            "type": "string",
                            "enum": ["modern", "intermediate", "old"],
                            "default": "intermediate",
                        },
                        "output_file": {"type": "string", "default": "/workspace/sslyze.json"},
                    },
                    "required": ["target"],
                },
            ),
            Tool(
                name="sslyze_cert_info",
                description="Detailed certificate information and validation.",
                inputSchema={
                    "type": "object",
                    "properties": {"target": {"type": "string"}},
                    "required": ["target"],
                },
            ),
        ]

    def skills_prompt(self) -> str:
        return """When to use SSLyze:
- Second opinion after testssl (faster, better JSON)
- Check Mozilla compliance: 'modern' is target, 'old' is a finding
- Certificate issues: expired, wrong hostname, SHA-1, untrusted CA
- NULL/EXPORT/DES/3DES/RC4 ciphers are CRITICAL findings"""

    def build_command(self, tool_name: str, arguments: dict[str, Any]) -> str:
        target = shlex.quote(arguments["target"])

        if tool_name == "sslyze_scan":
            out = shlex.quote(arguments.get("output_file") or "/workspace/sslyze.json")
            mozilla = shlex.quote(arguments.get("mozilla_config") or "intermediate")
            return f"sslyze --mozilla_config={mozilla} --json_out={out} {target} ; cat {out}"

        if tool_name == "sslyze_cert_info":
            # Certificate info is part of sslyze's default scan; stdout carries it.
            return f"sslyze {target}"

        raise NotImplementedError(f"sslyze has no build_command for {tool_name!r}")
