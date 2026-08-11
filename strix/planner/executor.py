"""Phase 5: turn discovery + scope + plugin selection into scan arguments."""

from __future__ import annotations

from typing import TYPE_CHECKING


if TYPE_CHECKING:
    import argparse

    from .discovery import DiscoveryResult
    from .scope_clarification import ScopeDecision


class ScanExecutor:
    """Translates a confirmed plan into the arguments the real scan needs."""

    def __init__(self, result: DiscoveryResult, scope: ScopeDecision, plugins: list[str]) -> None:
        self.result = result
        self.scope = scope
        self.plugins = plugins

    def build_instruction(self) -> str:
        """Summarize what discovery found so the agent doesn't have to rediscover it."""
        parts = [f"Discovery found: {self.result.target_type} target."]

        if self.result.technologies:
            parts.append(f"Technologies: {', '.join(self.result.technologies)}.")
        if self.result.frameworks:
            parts.append(f"Frameworks: {', '.join(self.result.frameworks)}.")
        if self.result.languages:
            parts.append(f"Languages: {', '.join(self.result.languages)}.")
        if self.result.has_tls:
            parts.append(f"TLS {self.result.tls_version or 'version unknown'}.")
        if self.result.has_waf:
            parts.append(f"WAF detected ({self.result.waf_type}) — use evasion techniques.")
        if self.result.has_smb:
            parts.append("SMB found — test for null sessions and open shares.")
        if self.result.cloud_provider:
            parts.append(f"Hosted on {self.result.cloud_provider.upper()}.")
        if self.scope.test_graphql:
            parts.append("GraphQL endpoint in scope — test introspection and injection.")
        if self.scope.test_api:
            parts.append(
                "API surface in scope — test enumeration and fuzzing."
                f"{f' Spec: {self.result.api_spec_url}.' if self.result.api_spec_url else ''}"
            )
        if self.scope.test_exposed_files and self.result.exposed_paths:
            paths = ", ".join(self.result.exposed_paths)
            parts.append(f"Sensitive paths reachable, investigate: {paths}.")
        if self.scope.test_credentials:
            username, _, rest = self.scope.test_credentials.partition(":")
            password, _, role = rest.partition(":")
            role_note = f" (role: {role})" if role else ""
            parts.append(
                f"Test credentials for authenticated testing{role_note}: "
                f"{username}:{password}."
            )
        if self.scope.aws_profile:
            parts.append(f"Use AWS profile '{self.scope.aws_profile}' for cloud testing.")
        if self.scope.out_of_scope:
            parts.append(f"OUT OF SCOPE — never test: {', '.join(self.scope.out_of_scope)}.")

        if self.scope.test_exploits:
            parts.append("AUTHORIZATION: active exploitation approved by the operator.")
        else:
            parts.append("MODE: report vulnerabilities only, no active exploitation.")

        return " ".join(parts)

    def apply_to_args(self, args: argparse.Namespace) -> None:
        """Mutate ``args`` in place so the real scan (whichever native
        backend was selected) picks up the plan."""
        args.plugins = ",".join(self.plugins) if self.plugins else None
        args.scan_mode = self.scope.scan_depth
        discovery_note = self.build_instruction()
        existing = getattr(args, "instruction", None)
        args.instruction = f"{discovery_note}\n\n{existing}" if existing else discovery_note
