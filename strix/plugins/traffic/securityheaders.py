"""HTTP Security Headers analyzer."""

from __future__ import annotations

import shlex
import textwrap
from typing import Any

from mcp.types import Tool

from strix.plugins.base import BasePlugin


class SecurityHeadersPlugin(BasePlugin):
    name = "securityheaders"
    category = "traffic"

    def dockerfile_snippet(self) -> str:
        return "RUN pip install --break-system-packages requests"

    def register_tools(self) -> list[Tool]:
        return [
            Tool(
                name="check_security_headers",
                description=(
                    "Analyze HTTP security headers: HSTS, CSP, X-Frame-Options, "
                    "X-Content-Type-Options, Referrer-Policy, Permissions-Policy."
                ),
                inputSchema={
                    "type": "object",
                    "properties": {
                        "url": {"type": "string"},
                        "follow_redirects": {"type": "boolean", "default": True},
                        "output_file": {"type": "string", "default": "/workspace/headers.json"},
                    },
                    "required": ["url"],
                },
            ),
            Tool(
                name="check_csp",
                description=(
                    "Deep Content-Security-Policy analysis: unsafe-inline, wildcards, data URIs."
                ),
                inputSchema={
                    "type": "object",
                    "properties": {"url": {"type": "string"}},
                    "required": ["url"],
                },
            ),
        ]

    def skills_prompt(self) -> str:
        return """When to check security headers:
- Run on EVERY web target before vulnerability scanning
- Missing HSTS: SSL stripping possible (MEDIUM/HIGH)
- Missing/weak CSP: XSS impact amplified (MEDIUM)
- Missing X-Frame-Options: Clickjacking (MEDIUM)
- Server header leaks version: information disclosure (LOW)"""

    def build_command(self, tool_name: str, arguments: dict[str, Any]) -> str:
        # No standalone CLI for header analysis: drive it with a small
        # inline python script using `requests`.
        if tool_name == "check_security_headers":
            url = arguments["url"]
            follow = bool(arguments.get("follow_redirects", True))
            out = arguments.get("output_file") or "/workspace/headers.json"
            script = textwrap.dedent(f"""
                import json, requests
                SECURITY_HEADERS = [
                    "Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options",
                    "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy",
                    "X-XSS-Protection", "Server",
                ]
                r = requests.get({url!r}, allow_redirects={follow!r}, timeout=15, verify=False)
                present = {{h: r.headers.get(h) for h in SECURITY_HEADERS if h in r.headers}}
                missing = [h for h in SECURITY_HEADERS if h not in r.headers and h != "Server"]
                result = {{
                    "url": {url!r}, "status_code": r.status_code,
                    "present_headers": present, "missing_headers": missing,
                    "all_headers": dict(r.headers),
                }}
                with open({out!r}, "w") as f:
                    json.dump(result, f, indent=2)
                print(json.dumps(result, indent=2))
            """).strip()
            return f"python3 -c {shlex.quote(script)}"

        if tool_name == "check_csp":
            url = arguments["url"]
            script = textwrap.dedent(f"""
                import json, requests
                r = requests.get({url!r}, timeout=15, verify=False)
                csp = r.headers.get("Content-Security-Policy", "")
                issues = []
                if not csp:
                    issues.append("No CSP header present")
                if "unsafe-inline" in csp:
                    issues.append("unsafe-inline present (XSS mitigation weakened)")
                if "unsafe-eval" in csp:
                    issues.append("unsafe-eval present")
                if "*" in csp:
                    issues.append("wildcard source present")
                if "data:" in csp:
                    issues.append("data: URI scheme allowed (can smuggle scripts)")
                print(json.dumps({{"csp": csp, "issues": issues}}, indent=2))
            """).strip()
            return f"python3 -c {shlex.quote(script)}"

        raise NotImplementedError(f"securityheaders has no build_command for {tool_name!r}")
