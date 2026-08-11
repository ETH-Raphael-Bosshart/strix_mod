"""NetExec plugin for Active Directory pentesting."""

from __future__ import annotations

import shlex
from typing import Any

from mcp.types import Tool

from strix.plugins.base import BasePlugin


class NetExecPlugin(BasePlugin):
    name = "netexec"
    category = "ad"

    def dockerfile_snippet(self) -> str:
        # No longer published to PyPI; upstream now ships only via git install.
        # Installed binary is "nxc". Pulls in aardwolf, which has no prebuilt
        # wheel and compiles a Rust extension, so a Rust toolchain (root-only
        # apt install) has to be present first.
        return (
            "USER root\n"
            "RUN apt-get update && apt-get install -y rustc cargo\n"
            "USER pentester\n"
            "RUN pip install --break-system-packages "
            "git+https://github.com/Pennyw0rth/NetExec"
        )

    def register_tools(self) -> list[Tool]:
        return [
            Tool(
                name="netexec_smb",
                description="SMB enumeration: shares, users, sessions, password spraying.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "target": {"type": "string"},
                        "username": {"type": "string"},
                        "password": {"type": "string"},
                        "hash": {"type": "string"},
                        "shares": {"type": "boolean", "default": True},
                        "spider": {"type": "string"},
                    },
                    "required": ["target"],
                },
            ),
            Tool(
                name="netexec_ldap",
                description="LDAP enumeration: users, groups, ACLs, GPOs.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "target": {"type": "string"},
                        "username": {"type": "string"},
                        "password": {"type": "string"},
                        "users": {"type": "boolean", "default": True},
                        "groups": {"type": "boolean", "default": True},
                    },
                    "required": ["target"],
                },
            ),
        ]

    def skills_prompt(self) -> str:
        return """When to use NetExec:
- Internal network pentests, after discovering Windows hosts (SMB 445)
- Try null session first: netexec_smb(target, username='', password='')
- If creds available: enumerate shares, spider for sensitive files
- Combine with BloodHound for attack path analysis"""

    def _auth_flags(self, arguments: dict[str, Any]) -> list[str]:
        flags = []
        if arguments.get("username") is not None:
            flags += ["-u", shlex.quote(arguments.get("username") or "")]
        if arguments.get("hash"):
            flags += ["-H", shlex.quote(arguments["hash"])]
        elif arguments.get("password") is not None:
            flags += ["-p", shlex.quote(arguments.get("password") or "")]
        return flags

    def build_command(self, tool_name: str, arguments: dict[str, Any]) -> str:
        target = shlex.quote(arguments["target"])

        if tool_name == "netexec_smb":
            parts = ["nxc", "smb", target, *self._auth_flags(arguments)]
            if arguments.get("shares", True):
                parts.append("--shares")
            if arguments.get("spider"):
                spider_target = shlex.quote(arguments["spider"])
                parts += ["-M", "spider_plus", "-o", f"TARGET_FILE={spider_target}"]
            return " ".join(parts)

        if tool_name == "netexec_ldap":
            parts = ["nxc", "ldap", target, *self._auth_flags(arguments)]
            if arguments.get("users", True):
                parts.append("--users")
            if arguments.get("groups", True):
                parts.append("--groups")
            return " ".join(parts)

        raise NotImplementedError(f"netexec has no build_command for {tool_name!r}")
