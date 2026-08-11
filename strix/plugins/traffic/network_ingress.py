"""Network ingress/egress analysis plugin."""

from __future__ import annotations

import shlex
import textwrap
from typing import Any

from mcp.types import Tool

from strix.plugins.base import BasePlugin


class NetworkIngressPlugin(BasePlugin):
    name = "network_ingress"
    category = "traffic"

    def dockerfile_snippet(self) -> str:
        # apt-get needs root; go install needs to run as pentester so the
        # binary lands in that user's GOPATH (the one on PATH at runtime).
        return (
            "USER root\n"
            "RUN apt-get update && apt-get install -y iptables nftables\n"
            "USER pentester\n"
            "RUN go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
        )

    def register_tools(self) -> list[Tool]:
        return [
            Tool(
                name="naabu_scan",
                description="Fast port scanner for ingress analysis.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "target": {"type": "string"},
                        "top_ports": {"type": "integer", "default": 1000},
                        "output_file": {"type": "string", "default": "/workspace/naabu.json"},
                    },
                    "required": ["target"],
                },
            ),
            Tool(
                name="firewall_audit",
                description=(
                    "Audit local firewall rules: default policies, exposed management "
                    "ports, Docker socket."
                ),
                inputSchema={
                    "type": "object",
                    "properties": {
                        "check_iptables": {"type": "boolean", "default": True},
                        "check_nftables": {"type": "boolean", "default": True},
                    },
                },
            ),
            Tool(
                name="egress_test",
                description=(
                    "Test outbound connectivity: which ports/protocols can reach the "
                    "internet? Identifies exfiltration paths."
                ),
                inputSchema={
                    "type": "object",
                    "properties": {
                        "test_host": {"type": "string", "default": "1.1.1.1"},
                        "ports": {"type": "string", "default": "22,53,80,443,465,587,993,995"},
                    },
                },
            ),
        ]

    def skills_prompt(self) -> str:
        return """When to analyze network ingress/egress:
- ALWAYS run naabu_scan on target's public IP
- Management ports exposed (22, 3389, 5985): CRITICAL
- Database ports exposed (3306, 5432, 27017): CRITICAL
- Docker API (2375) or K8s API (6443, 10250) exposed: CRITICAL
- Unrestricted egress (all ports open outbound): MEDIUM"""

    def build_command(self, tool_name: str, arguments: dict[str, Any]) -> str:
        if tool_name == "naabu_scan":
            target = shlex.quote(arguments["target"])
            top_ports = int(arguments.get("top_ports") or 1000)
            out = shlex.quote(arguments.get("output_file") or "/workspace/naabu.json")
            return f"naabu -host {target} -top-ports {top_ports} -json -o {out} ; cat {out}"

        if tool_name == "firewall_audit":
            parts = []
            if arguments.get("check_iptables", True):
                parts.append(
                    "echo '--- iptables ---'; iptables -L -n -v 2>&1 || echo 'iptables unavailable'"
                )
            if arguments.get("check_nftables", True):
                parts.append(
                    "echo '--- nftables ---'; nft list ruleset 2>&1 || echo 'nftables unavailable'"
                )
            parts.append(
                "echo '--- docker socket ---'; "
                "ls -la /var/run/docker.sock 2>/dev/null || echo 'not exposed to this container'"
            )
            return " ; ".join(parts)

        if tool_name == "egress_test":
            host = arguments.get("test_host") or "1.1.1.1"
            ports = arguments.get("ports") or "22,53,80,443,465,587,993,995"
            return textwrap.dedent(f"""
                for p in $(echo {shlex.quote(ports)} | tr ',' ' '); do
                  if timeout 2 bash -c "echo > /dev/tcp/{shlex.quote(host)}/$p" 2>/dev/null; then
                    echo "$p open"
                  else
                    echo "$p closed_or_filtered"
                  fi
                done
            """).strip()

        raise NotImplementedError(f"network_ingress has no build_command for {tool_name!r}")
