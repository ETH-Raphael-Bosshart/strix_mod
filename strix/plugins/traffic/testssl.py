"""testssl.sh plugin for comprehensive TLS/SSL analysis."""

from __future__ import annotations

import shlex
from typing import Any

from mcp.types import Tool

from strix.plugins.base import BasePlugin


class TestSSLPlugin(BasePlugin):
    name = "testssl"
    category = "traffic"

    def dockerfile_snippet(self) -> str:
        # /opt and /usr/local/bin are root-owned; the base image's last USER
        # is the unprivileged pentester, so switch up for the clone+symlink
        # and back down afterwards (pentester only needs read+exec at scan time).
        return (
            "USER root\n"
            "RUN git clone --depth 1 https://github.com/drwetter/testssl.sh.git /opt/testssl && "
            "ln -s /opt/testssl/testssl.sh /usr/local/bin/testssl\n"
            "USER pentester"
        )

    def register_tools(self) -> list[Tool]:
        return [
            Tool(
                name="testssl_scan",
                description=(
                    "Comprehensive TLS/SSL scan: protocols, ciphers, certificate chain, "
                    "vulnerabilities (Heartbleed, CRIME, BREACH, POODLE etc.), HSTS, DANE, OCSP."
                ),
                inputSchema={
                    "type": "object",
                    "properties": {
                        "target": {"type": "string", "description": "Host:port or URL"},
                        "mode": {
                            "type": "string",
                            "enum": ["full", "quick", "vulnerabilities", "cipher"],
                            "default": "full",
                        },
                        "output_file": {"type": "string", "default": "/workspace/testssl.json"},
                    },
                    "required": ["target"],
                },
            ),
            Tool(
                name="testssl_protocols",
                description="Quick protocol check only (SSLv2, SSLv3, TLS 1.0-1.3).",
                inputSchema={
                    "type": "object",
                    "properties": {"target": {"type": "string"}},
                    "required": ["target"],
                },
            ),
        ]

    def skills_prompt(self) -> str:
        return """When to use testssl:
- ALWAYS run on any HTTPS target BEFORE web testing
- Critical findings: SSLv2/SSLv3 enabled, TLS 1.0/1.1, weak ciphers (RC4, DES),
  expired/self-signed certs, missing HSTS, Heartbleed, ROBOT, Logjam
- If TLS 1.3 not supported: flag as medium
- If HSTS missing: flag as medium (enables SSL stripping)"""

    def build_command(self, tool_name: str, arguments: dict[str, Any]) -> str:
        target = shlex.quote(arguments["target"])

        if tool_name == "testssl_scan":
            out = shlex.quote(arguments.get("output_file") or "/workspace/testssl.json")
            mode_flag = {
                "full": "",
                "quick": "--fast",
                "vulnerabilities": "-U",
                "cipher": "-e",
            }.get(arguments.get("mode") or "full", "")
            flags = f"{mode_flag} " if mode_flag else ""
            return f"testssl --quiet --jsonfile {out} {flags}{target} ; cat {out}"

        if tool_name == "testssl_protocols":
            return f"testssl --quiet -p {target}"

        raise NotImplementedError(f"testssl has no build_command for {tool_name!r}")
