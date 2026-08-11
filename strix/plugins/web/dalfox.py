"""DalFox plugin for XSS detection."""

from __future__ import annotations

import shlex
from typing import Any

from mcp.types import Tool

from strix.plugins.base import BasePlugin


class DalFoxPlugin(BasePlugin):
    name = "dalfox"
    category = "web"

    def dockerfile_snippet(self) -> str:
        return "RUN go install github.com/hahwul/dalfox/v2@latest"

    def register_tools(self) -> list[Tool]:
        return [
            Tool(
                name="dalfox_scan",
                description="Advanced XSS scanner with WAF evasion and auto PoC generation.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "url": {"type": "string"},
                        "data": {"type": "string", "description": "POST data"},
                        "cookie": {"type": "string"},
                        "blind": {"type": "string", "description": "Blind XSS callback URL"},
                        "waf_evasion": {"type": "boolean", "default": True},
                        "output_file": {"type": "string", "default": "/workspace/dalfox.json"},
                    },
                    "required": ["url"],
                },
            ),
            Tool(
                name="dalfox_pipe",
                description="Pipe URLs from file to DalFox for batch XSS testing.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "url_file": {"type": "string"},
                        "output_file": {
                            "type": "string",
                            "default": "/workspace/dalfox_batch.json",
                        },
                    },
                    "required": ["url_file"],
                },
            ),
        ]

    def skills_prompt(self) -> str:
        return """When to use DalFox:
- After discovering forms/parameters via crawling or ffuf
- ALWAYS use waf_evasion=true on production targets
- Finds XSS that Nuclei templates miss
- Verify DOM XSS with browser_action screenshot"""

    def build_command(self, tool_name: str, arguments: dict[str, Any]) -> str:
        out = shlex.quote(arguments.get("output_file") or "/workspace/dalfox.json")

        if tool_name == "dalfox_scan":
            url = shlex.quote(arguments["url"])
            parts = ["dalfox", "url", url, "--format", "json", "-o", out]
            if arguments.get("data"):
                parts += ["-d", shlex.quote(arguments["data"])]
            if arguments.get("cookie"):
                parts += ["-C", shlex.quote(arguments["cookie"])]
            if arguments.get("blind"):
                parts += ["-b", shlex.quote(arguments["blind"])]
            if arguments.get("waf_evasion", True):
                parts += ["--waf-evasion"]
            return " ".join(parts) + f" ; cat {out}"

        if tool_name == "dalfox_pipe":
            url_file = shlex.quote(arguments["url_file"])
            return f"cat {url_file} | dalfox pipe --format json -o {out} ; cat {out}"

        raise NotImplementedError(f"dalfox has no build_command for {tool_name!r}")
