"""Shodan plugin for internet-wide reconnaissance."""

from __future__ import annotations

import os
import shlex
from typing import Any

from mcp.types import Tool

from strix.plugins.base import BasePlugin


class ShodanPlugin(BasePlugin):
    name = "shodan"
    category = "recon"

    def dockerfile_snippet(self) -> str:
        return "RUN pip install --break-system-packages shodan"

    def register_tools(self) -> list[Tool]:
        return [
            Tool(
                name="shodan_host",
                description="Look up host information from Shodan (ports, banners, vulns).",
                inputSchema={
                    "type": "object",
                    "properties": {"ip": {"type": "string"}},
                    "required": ["ip"],
                },
            ),
            Tool(
                name="shodan_search",
                description="Search Shodan for targets matching a query.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                        "limit": {"type": "integer", "default": 10},
                    },
                    "required": ["query"],
                },
            ),
        ]

    def skills_prompt(self) -> str:
        return """When to use Shodan:
- Run shodan_host on target IPs BEFORE active scanning (passive recon)
- Reveals: open ports, SSL certs, known CVEs, technology stack
- Requires SHODAN_API_KEY env var in the sandbox
- Use shodan_search to find related infrastructure"""

    def validate_prerequisites(self) -> list[str]:
        if not os.environ.get("SHODAN_API_KEY"):
            return ["SHODAN_API_KEY env var not set"]
        return []

    def build_command(self, tool_name: str, arguments: dict[str, Any]) -> str:
        # Driven through the python `shodan` lib directly rather than the
        # `shodan` CLI: the CLI persists its key via `shodan init` into a
        # config file instead of reading SHODAN_API_KEY at call time, which
        # doesn't fit a one-shot non-interactive sandbox call.
        if tool_name == "shodan_host":
            ip = arguments["ip"]
            script = (
                "import os, json, shodan; "
                "api = shodan.Shodan(os.environ['SHODAN_API_KEY']); "
                f"print(json.dumps(api.host({ip!r}), default=str))"
            )
            return f"python3 -c {shlex.quote(script)}"

        if tool_name == "shodan_search":
            query = arguments["query"]
            limit = int(arguments.get("limit") or 10)
            script = (
                "import os, json, shodan; "
                "api = shodan.Shodan(os.environ['SHODAN_API_KEY']); "
                f"r = api.search({query!r}); "
                f"print(json.dumps(r.get('matches', [])[:{limit}], default=str))"
            )
            return f"python3 -c {shlex.quote(script)}"

        raise NotImplementedError(f"shodan has no build_command for {tool_name!r}")
