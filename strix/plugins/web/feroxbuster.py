"""Feroxbuster plugin for recursive content discovery."""

from __future__ import annotations

import shlex
from typing import Any

from mcp.types import Tool

from strix.plugins.base import BasePlugin


class FeroxbusterPlugin(BasePlugin):
    name = "feroxbuster"
    category = "web"

    def dockerfile_snippet(self) -> str:
        return (
            "RUN apt-get update && apt-get install -y feroxbuster || "
            "curl -sL https://raw.githubusercontent.com/epi052/feroxbuster/main/install-nix.sh "
            "| bash -s -- --to /usr/local/bin"
        )

    def register_tools(self) -> list[Tool]:
        return [
            Tool(
                name="feroxbuster_scan",
                description=(
                    "Recursive content/directory discovery. Faster and smarter than "
                    "dirbuster/gobuster."
                ),
                inputSchema={
                    "type": "object",
                    "properties": {
                        "url": {"type": "string"},
                        "wordlist": {
                            "type": "string",
                            "default": (
                                "/usr/share/seclists/Discovery/Web-Content/"
                                "raft-medium-directories.txt"
                            ),
                        },
                        "extensions": {"type": "string", "description": "e.g. php,asp,html"},
                        "depth": {"type": "integer", "default": 3},
                        "threads": {"type": "integer", "default": 50},
                        "output_file": {"type": "string", "default": "/workspace/feroxbuster.txt"},
                    },
                    "required": ["url"],
                },
            ),
        ]

    def skills_prompt(self) -> str:
        return """When to use Feroxbuster:
- ALWAYS run on web targets for directory/file discovery
- Use BEFORE testing individual endpoints
- Recursive by default — finds nested paths
- Better than ffuf for directory brute-forcing"""

    def build_command(self, tool_name: str, arguments: dict[str, Any]) -> str:
        if tool_name == "feroxbuster_scan":
            url = shlex.quote(arguments["url"])
            wordlist = shlex.quote(
                arguments.get("wordlist")
                or "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt"
            )
            depth = int(arguments.get("depth") or 3)
            threads = int(arguments.get("threads") or 50)
            out = shlex.quote(arguments.get("output_file") or "/workspace/feroxbuster.txt")
            parts = [
                "feroxbuster", "-u", url, "-w", wordlist,
                "-d", str(depth), "-t", str(threads),
                "--silent", "-o", out,
            ]
            if arguments.get("extensions"):
                parts += ["-x", shlex.quote(arguments["extensions"])]
            return " ".join(parts) + f" ; cat {out}"

        raise NotImplementedError(f"feroxbuster has no build_command for {tool_name!r}")
