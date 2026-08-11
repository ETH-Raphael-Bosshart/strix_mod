"""Kiterunner plugin for API route discovery."""

from __future__ import annotations

import shlex
from typing import Any

from mcp.types import Tool

from strix.plugins.base import BasePlugin


class KiterunnerPlugin(BasePlugin):
    name = "kiterunner"
    category = "web"

    def dockerfile_snippet(self) -> str:
        # kr itself installs as pentester (GOPATH/bin must stay in that user's
        # home to be on PATH); the wordlists go under /opt, which is root-owned,
        # so that half needs root and a chown back for the pentester read at scan time.
        return (
            "RUN go install github.com/assetnote/kiterunner/cmd/kiterunner@latest && "
            "mv \"$(go env GOPATH)/bin/kiterunner\" \"$(go env GOPATH)/bin/kr\"\n"
            "USER root\n"
            "RUN mkdir -p /opt/kiterunner-wordlists && "
            "curl -sL https://wordlists-cdn.assetnote.io/data/kiterunner/routes-large.kite.tar.gz "
            "-o /tmp/kr-wordlists.tar.gz && "
            "tar -xzf /tmp/kr-wordlists.tar.gz -C /opt/kiterunner-wordlists && "
            "rm /tmp/kr-wordlists.tar.gz && "
            "chown -R pentester:pentester /opt/kiterunner-wordlists\n"
            "USER pentester"
        )

    def register_tools(self) -> list[Tool]:
        return [
            Tool(
                name="kiterunner_scan",
                description=(
                    "API route brute-forcing using Assetnote wordlists. Finds hidden API "
                    "endpoints."
                ),
                inputSchema={
                    "type": "object",
                    "properties": {
                        "target": {"type": "string"},
                        "wordlist": {"type": "string", "default": "routes-large"},
                        "output_file": {"type": "string", "default": "/workspace/kiterunner.txt"},
                    },
                    "required": ["target"],
                },
            ),
        ]

    def skills_prompt(self) -> str:
        return """When to use Kiterunner:
- After initial recon reveals an API (REST, GraphQL endpoints)
- Better than ffuf for API route discovery (understands HTTP methods)
- Run BEFORE testing individual endpoints"""

    def build_command(self, tool_name: str, arguments: dict[str, Any]) -> str:
        if tool_name == "kiterunner_scan":
            target = shlex.quote(arguments["target"])
            wordlist = arguments.get("wordlist") or "routes-large"
            wordlist_path = shlex.quote(f"/opt/kiterunner-wordlists/{wordlist}.kite")
            out = shlex.quote(arguments.get("output_file") or "/workspace/kiterunner.txt")
            return f"kr scan {target} -w {wordlist_path} -x 20 2>&1 | tee {out}"

        raise NotImplementedError(f"kiterunner has no build_command for {tool_name!r}")
