"""Amass plugin for advanced subdomain enumeration."""

from __future__ import annotations

import shlex
from typing import Any

from mcp.types import Tool

from strix.plugins.base import BasePlugin


class AmassPlugin(BasePlugin):
    name = "amass"
    category = "recon"

    def dockerfile_snippet(self) -> str:
        return (
            "RUN apt-get update && apt-get install -y amass || "
            "go install github.com/owasp-amass/amass/v4/...@master"
        )

    def register_tools(self) -> list[Tool]:
        return [
            Tool(
                name="amass_enum",
                description=(
                    "Passive and active subdomain enumeration. More thorough than subfinder."
                ),
                inputSchema={
                    "type": "object",
                    "properties": {
                        "domain": {"type": "string"},
                        "mode": {
                            "type": "string",
                            "enum": ["passive", "active"],
                            "default": "passive",
                        },
                        "output_file": {
                            "type": "string",
                            "default": "/workspace/amass_results.txt",
                        },
                    },
                    "required": ["domain"],
                },
            ),
            Tool(
                name="amass_intel",
                description="Find root domains from ASN, IP ranges, or org name.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "asn": {"type": "string"},
                        "ip_range": {"type": "string"},
                        "org": {"type": "string"},
                        "output_file": {
                            "type": "string",
                            "default": "/workspace/amass_intel.txt",
                        },
                    },
                },
            ),
        ]

    def skills_prompt(self) -> str:
        return """When to use Amass:
- ALWAYS run amass_enum BEFORE nmap on web targets
- Use passive mode first, active only if <10 subdomains found
- Feed results into httpx or nmap for live host detection
- Use amass_intel if you know the target's ASN or IP range"""

    def build_command(self, tool_name: str, arguments: dict[str, Any]) -> str:
        if tool_name == "amass_enum":
            domain = shlex.quote(arguments["domain"])
            flag = "-active" if arguments.get("mode") == "active" else "-passive"
            out = shlex.quote(arguments.get("output_file") or "/workspace/amass_results.txt")
            return f"amass enum {flag} -d {domain} -o {out} && cat {out}"

        if tool_name == "amass_intel":
            out = shlex.quote(arguments.get("output_file") or "/workspace/amass_intel.txt")
            parts = ["amass", "intel"]
            if arguments.get("asn"):
                parts += ["-asn", shlex.quote(arguments["asn"])]
            if arguments.get("ip_range"):
                parts += ["-cidr", shlex.quote(arguments["ip_range"])]
            if arguments.get("org"):
                parts += ["-org", shlex.quote(arguments["org"])]
            parts += ["-o", out]
            return " ".join(parts) + f" && cat {out}"

        raise NotImplementedError(f"amass has no build_command for {tool_name!r}")
