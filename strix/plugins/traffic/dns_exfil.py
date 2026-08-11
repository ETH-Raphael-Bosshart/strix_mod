"""DNS exfiltration and tunneling detection plugin."""

from __future__ import annotations

import shlex
import textwrap
from typing import Any

from mcp.types import Tool

from strix.plugins.base import BasePlugin


class DNSExfilPlugin(BasePlugin):
    name = "dns_exfil"
    category = "traffic"

    def dockerfile_snippet(self) -> str:
        # apt-get needs root; the base image's last USER is the unprivileged
        # pentester, so switch up for the install and back down afterwards.
        return (
            "USER root\n"
            "RUN apt-get update && apt-get install -y iodine dnsutils dnstwist tshark\n"
            "USER pentester"
        )

    def register_tools(self) -> list[Tool]:
        return [
            Tool(
                name="dns_exfil_test",
                description="Test if DNS exfiltration is possible from the target network.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "domain": {
                            "type": "string",
                            "description": "Controlled domain for testing",
                        },
                        "dns_server": {"type": "string"},
                        "payload_size": {"type": "integer", "default": 100},
                    },
                    "required": ["domain"],
                },
            ),
            Tool(
                name="dns_tunnel_detect",
                description=(
                    "Analyze DNS traffic for tunneling indicators: high query volume, "
                    "long subdomains, TXT abuse, entropy."
                ),
                inputSchema={
                    "type": "object",
                    "properties": {
                        "pcap_file": {"type": "string"},
                        "interface": {"type": "string"},
                        "duration": {"type": "integer", "default": 60},
                    },
                },
            ),
            Tool(
                name="dnstwist_scan",
                description="Find typo-squatted domains for phishing/exfiltration detection.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "domain": {"type": "string"},
                        "output_file": {"type": "string", "default": "/workspace/dnstwist.json"},
                    },
                    "required": ["domain"],
                },
            ),
        ]

    def skills_prompt(self) -> str:
        return """When to test DNS exfiltration:
- If target is in restricted network (corporate, production)
- DNS is often the ONLY outbound protocol allowed
- If successful: CRITICAL finding (data exfiltration possible)
- Indicators: >100 queries/min, subdomains >50 chars, base64 in TXT records"""

    def build_command(self, tool_name: str, arguments: dict[str, Any]) -> str:
        if tool_name == "dns_exfil_test":
            domain = arguments["domain"]
            size = min(int(arguments.get("payload_size") or 100), 63)  # DNS label limit
            dig_args = ["dig", "+time=3", "+tries=1", "+short", "TXT"]
            if arguments.get("dns_server"):
                dig_args.append(f"@{arguments['dns_server']}")
            # Random label of the requested size queried as a subdomain: if it
            # resolves (or times out with no network-level block), egress DNS
            # reaches the controlled domain's authoritative server.
            script = textwrap.dedent(f"""
                import random, string, subprocess
                label = ''.join(random.choices(string.ascii_lowercase + string.digits, k={size}))
                fqdn = f"{{label}}.{domain}"
                out = subprocess.run({dig_args!r} + [fqdn], capture_output=True, text=True)
                print(f"query: {{fqdn}}")
                print(f"exit_code: {{out.returncode}}")
                print(f"response: {{out.stdout.strip() or '(empty)'}}" )
                print("DNS egress appears", "OPEN" if out.returncode == 0 else "BLOCKED/FILTERED")
            """).strip()
            return f"python3 -c {shlex.quote(script)}"

        if tool_name == "dns_tunnel_detect":
            duration = int(arguments.get("duration") or 60)
            iface = shlex.quote(arguments.get("interface") or "eth0")
            pcap = arguments.get("pcap_file")
            dns_fields = "-Y dns -T fields -e dns.qry.name"
            if pcap:
                capture = f"tshark -r {shlex.quote(pcap)} {dns_fields}"
            else:
                capture = (
                    f"timeout {duration} tshark -i {iface} -a duration:{duration} {dns_fields}"
                )
            script = textwrap.dedent(f"""
                import subprocess, statistics
                out = subprocess.run({capture!r}, shell=True, capture_output=True, text=True)
                names = [n for n in out.stdout.splitlines() if n.strip()]
                long_labels = [n for n in names if len(n) > 50]
                lengths = [len(n) for n in names] or [0]
                print(f"total_queries={{len(names)}}")
                print(f"long_subdomains(>50chars)={{len(long_labels)}}")
                print(f"avg_length={{statistics.mean(lengths):.1f}}")
                if len(names) > 0 and len(long_labels) / len(names) > 0.1:
                    print("VERDICT: tunneling indicators present")
                else:
                    print("VERDICT: no strong tunneling indicators")
            """).strip()
            return f"python3 -c {shlex.quote(script)}"

        if tool_name == "dnstwist_scan":
            domain = shlex.quote(arguments["domain"])
            out = shlex.quote(arguments.get("output_file") or "/workspace/dnstwist.json")
            return f"dnstwist --format json {domain} > {out} ; cat {out}"

        raise NotImplementedError(f"dns_exfil has no build_command for {tool_name!r}")
