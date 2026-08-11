"""mitmproxy plugin for traffic interception and analysis."""

from __future__ import annotations

import shlex
import textwrap
from typing import Any
from urllib.parse import urlparse

from mcp.types import Tool

from strix.plugins.base import BasePlugin


class MitmProxyPlugin(BasePlugin):
    name = "mitmproxy"
    category = "traffic"

    def dockerfile_snippet(self) -> str:
        return "RUN pip install --break-system-packages mitmproxy"

    def register_tools(self) -> list[Tool]:
        return [
            Tool(
                name="mitm_capture",
                description="Capture and analyze HTTP/HTTPS traffic for sensitive data leaks.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "target_url": {"type": "string"},
                        "duration": {"type": "integer", "default": 30},
                        "output_file": {"type": "string", "default": "/workspace/mitm_flows"},
                    },
                    "required": ["target_url"],
                },
            ),
            Tool(
                name="mitm_analyze_leaks",
                description=(
                    "Analyze captured flows for data leaks: API keys in URLs, "
                    "plaintext passwords, PII, CORS misconfig."
                ),
                inputSchema={
                    "type": "object",
                    "properties": {"flow_file": {"type": "string"}},
                    "required": ["flow_file"],
                },
            ),
        ]

    def skills_prompt(self) -> str:
        return """When to use mitmproxy:
- After initial recon to understand data flows
- Verify if sensitive data travels unencrypted
- Critical: API key in URL, plaintext password, PII in response
- CORS: Access-Control-Allow-Origin: * + credentials = HIGH"""

    def build_command(self, tool_name: str, arguments: dict[str, Any]) -> str:
        if tool_name == "mitm_capture":
            duration = int(arguments.get("duration") or 30)
            out = shlex.quote(arguments.get("output_file") or "/workspace/mitm_flows")
            host = urlparse(arguments["target_url"]).hostname or arguments["target_url"]
            allow_hosts = shlex.quote(host.replace(".", r"\."))
            # Records everything reaching the sandbox's transparent proxy for
            # `duration` seconds, scoped to the target host.
            return (
                f"timeout {duration} mitmdump -q --mode regular "
                f"--allow-hosts {allow_hosts} -w {out} ; echo done"
            )

        if tool_name == "mitm_analyze_leaks":
            flow_file = arguments["flow_file"]
            script = textwrap.dedent(f"""
                import re, json
                from mitmproxy.io import FlowReader
                patterns = {{
                    "api_key_in_url": re.compile(r"[?&](api[_-]?key|token|secret)=[^&\\s]+", re.I),
                    "password_in_body": re.compile(
                        r'"?password"?\\s*[:=]\\s*"?[^",&\\s]{{3,}}', re.I
                    ),
                    "aws_key": re.compile(r"AKIA[0-9A-Z]{{16}}"),
                }}
                findings = []
                with open({flow_file!r}, "rb") as fh:
                    for flow in FlowReader(fh).stream():
                        if not hasattr(flow, "request"):
                            continue
                        url = flow.request.pretty_url
                        resp = flow.response
                        cors = resp.headers.get("Access-Control-Allow-Origin") if resp else None
                        cred_hdr = "Access-Control-Allow-Credentials"
                        creds = resp.headers.get(cred_hdr) if resp else None
                        if cors == "*" and creds == "true":
                            cors_type = "cors_wildcard_with_credentials"
                            findings.append({{"type": cors_type, "url": url}})
                        for label, pat in patterns.items():
                            if pat.search(url):
                                findings.append({{"type": label, "location": "url", "url": url}})
                            body = resp.get_text() if resp and resp.content else ""
                            if body and pat.search(body):
                                loc = "response_body"
                                findings.append({{"type": label, "location": loc, "url": url}})
                print(json.dumps(findings, indent=2))
            """).strip()
            return f"python3 -c {shlex.quote(script)}"

        raise NotImplementedError(f"mitmproxy has no build_command for {tool_name!r}")
