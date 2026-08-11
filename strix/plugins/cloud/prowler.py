"""Prowler plugin for AWS/Azure/GCP security scanning."""

from __future__ import annotations

import os
import shlex
from typing import Any

from mcp.types import Tool

from strix.plugins.base import BasePlugin


class ProwlerPlugin(BasePlugin):
    name = "prowler"
    category = "cloud"

    def dockerfile_snippet(self) -> str:
        return (
            "RUN pip install --break-system-packages prowler && "
            "mkdir -p /workspace/prowler-reports"
        )

    def register_tools(self) -> list[Tool]:
        return [
            Tool(
                name="prowler_scan",
                description="CIS Benchmark and security scanner for AWS, Azure, GCP.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "provider": {"type": "string", "enum": ["aws", "azure", "gcp"]},
                        "severity": {
                            "type": "string",
                            "enum": ["critical", "high", "medium", "low"],
                            "default": "medium",
                        },
                        "service": {
                            "type": "string",
                            "description": "Specific service (ec2, s3, iam, etc.)",
                        },
                        "output_dir": {"type": "string", "default": "/workspace/prowler-reports"},
                    },
                    "required": ["provider"],
                },
            ),
        ]

    def skills_prompt(self) -> str:
        return """When to use Prowler:
- ONLY when cloud credentials are available
- Start with severity=critical for quick wins
- Focus on: S3 buckets, IAM policies, Security Groups, KMS
- Correlate with application vulns: exposed S3 + IDOR = data breach"""

    def validate_prerequisites(self) -> list[str]:
        cloud_env_vars = ["AWS_ACCESS_KEY_ID", "AZURE_CLIENT_ID", "GOOGLE_APPLICATION_CREDENTIALS"]
        if not any(k in os.environ for k in cloud_env_vars):
            return ["No cloud credentials found"]
        return []

    def build_command(self, tool_name: str, arguments: dict[str, Any]) -> str:
        if tool_name == "prowler_scan":
            provider = shlex.quote(arguments["provider"])
            severity = shlex.quote(arguments.get("severity") or "medium")
            out_dir = shlex.quote(arguments.get("output_dir") or "/workspace/prowler-reports")
            parts = ["prowler", provider, "--severity", severity, "--output-directory", out_dir]
            if arguments.get("service"):
                parts += ["--service", shlex.quote(arguments["service"])]
            return " ".join(parts)

        raise NotImplementedError(f"prowler has no build_command for {tool_name!r}")
