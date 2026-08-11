"""kube-hunter plugin for Kubernetes security testing."""

from __future__ import annotations

import shlex
from typing import Any

from mcp.types import Tool

from strix.plugins.base import BasePlugin


class KubeHunterPlugin(BasePlugin):
    name = "kubehunter"
    category = "cloud"

    def dockerfile_snippet(self) -> str:
        # kube-hunter pulls in netifaces, which compiles a C extension against
        # Python.h. That header isn't in the base image, and installing it
        # via apt needs root (the base image's last USER is pentester).
        return (
            "USER root\n"
            "RUN apt-get update && apt-get install -y python3-dev\n"
            "USER pentester\n"
            "RUN pip install --break-system-packages kube-hunter"
        )

    def register_tools(self) -> list[Tool]:
        return [
            Tool(
                name="kubehunter_scan",
                description=(
                    "Kubernetes cluster security scanner. Finds misconfigurations and "
                    "vulnerabilities."
                ),
                inputSchema={
                    "type": "object",
                    "properties": {
                        "target": {"type": "string", "description": "K8s API server or CIDR range"},
                        "active": {"type": "boolean", "default": False},
                        "output_file": {"type": "string", "default": "/workspace/kubehunter.json"},
                    },
                    "required": ["target"],
                },
            ),
        ]

    def skills_prompt(self) -> str:
        return """When to use kube-hunter:
- When K8s API (6443, 10250) is discovered via port scan
- Start with passive mode, switch to active only with authorization
- Critical: unauthenticated kubelet, exposed dashboard, RBAC misconfig"""

    def build_command(self, tool_name: str, arguments: dict[str, Any]) -> str:
        if tool_name == "kubehunter_scan":
            target = shlex.quote(arguments["target"])
            out = shlex.quote(arguments.get("output_file") or "/workspace/kubehunter.json")
            parts = ["kube-hunter", "--remote", target, "--report", "json"]
            if arguments.get("active"):
                parts += ["--active"]
            # kube-hunter has no reliable --output-file flag across versions;
            # redirect stdout (its JSON report) to the requested file.
            return " ".join(parts) + f" > {out} ; cat {out}"

        raise NotImplementedError(f"kubehunter has no build_command for {tool_name!r}")
