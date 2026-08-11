"""BloodHound plugin for AD attack path analysis."""

from __future__ import annotations

import shlex
from typing import Any

from mcp.types import Tool

from strix.plugins.base import BasePlugin


class BloodHoundPlugin(BasePlugin):
    name = "bloodhound"
    category = "ad"

    def dockerfile_snippet(self) -> str:
        # PyPI package "bloodhound" installs the `bloodhound-python` console script.
        return "RUN pip install --break-system-packages bloodhound"

    def register_tools(self) -> list[Tool]:
        return [
            Tool(
                name="bloodhound_collect",
                description="Collect AD data for BloodHound attack path analysis.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "domain": {"type": "string"},
                        "username": {"type": "string"},
                        "password": {"type": "string"},
                        "dc": {"type": "string", "description": "Domain Controller IP"},
                        "collection": {
                            "type": "string",
                            "enum": ["all", "default", "session", "acl"],
                            "default": "all",
                        },
                        "output_dir": {"type": "string", "default": "/workspace/bloodhound"},
                    },
                    "required": ["domain", "username", "password", "dc"],
                },
            ),
        ]

    def skills_prompt(self) -> str:
        return """When to use BloodHound:
- After obtaining ANY domain credentials
- Reveals: shortest path to Domain Admin, Kerberoastable accounts, ACL abuse
- Collect first, analyze the JSON output for attack paths
- Combine with netexec and impacket for exploitation"""

    def build_command(self, tool_name: str, arguments: dict[str, Any]) -> str:
        if tool_name == "bloodhound_collect":
            out_dir = arguments.get("output_dir") or "/workspace/bloodhound"
            collection_map = {
                "all": "All",
                "default": "Default",
                "session": "Session",
                "acl": "ACL",
            }
            collection = collection_map.get(arguments.get("collection") or "all", "All")
            return (
                f"mkdir -p {shlex.quote(out_dir)} && cd {shlex.quote(out_dir)} && "
                f"bloodhound-python -d {shlex.quote(arguments['domain'])} "
                f"-u {shlex.quote(arguments['username'])} -p {shlex.quote(arguments['password'])} "
                f"-ns {shlex.quote(arguments['dc'])} -c {shlex.quote(collection)} --zip "
                f"&& ls -la {shlex.quote(out_dir)}"
            )

        raise NotImplementedError(f"bloodhound has no build_command for {tool_name!r}")
