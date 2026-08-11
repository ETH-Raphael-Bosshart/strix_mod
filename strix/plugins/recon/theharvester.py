"""theHarvester plugin for email and subdomain enumeration."""

from __future__ import annotations

import shlex
from typing import Any

from mcp.types import Tool

from strix.plugins.base import BasePlugin


class TheHarvesterPlugin(BasePlugin):
    name = "theharvester"
    category = "recon"

    def dockerfile_snippet(self) -> str:
        return "RUN pip install --break-system-packages theHarvester"

    def register_tools(self) -> list[Tool]:
        return [
            Tool(
                name="theharvester_scan",
                description="Find emails, subdomains, hosts, and IPs using OSINT sources.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "domain": {"type": "string"},
                        "source": {
                            "type": "string",
                            "enum": ["all", "google", "bing", "linkedin", "github"],
                            "default": "all",
                        },
                        "limit": {"type": "integer", "default": 500},
                        "output_file": {"type": "string", "default": "/workspace/harvester"},
                    },
                    "required": ["domain"],
                },
            ),
        ]

    def skills_prompt(self) -> str:
        return """When to use theHarvester:
- Early recon phase to find employee emails and subdomains
- Emails useful for: password spraying, phishing simulations
- Combine with amass for comprehensive subdomain coverage"""

    def build_command(self, tool_name: str, arguments: dict[str, Any]) -> str:
        if tool_name == "theharvester_scan":
            domain = shlex.quote(arguments["domain"])
            source = shlex.quote(arguments.get("source") or "all")
            limit = int(arguments.get("limit") or 500)
            # theHarvester writes <basename>.json/.xml next to -f; pass the
            # basename through and cat the json result back.
            out_base = arguments.get("output_file") or "/workspace/harvester"
            out_base = out_base.removesuffix(".json")
            out = shlex.quote(out_base)
            return f"theHarvester -d {domain} -b {source} -l {limit} -f {out} && cat {out}.json"

        raise NotImplementedError(f"theharvester has no build_command for {tool_name!r}")
