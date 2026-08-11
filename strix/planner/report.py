"""Phase 1: render the discovery result as a readable report."""

from __future__ import annotations

from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from .discovery import DiscoveryResult


_SEPARATOR = "=" * 60


def format_discovery_report(result: DiscoveryResult) -> str:
    """Format discovery results for display."""
    lines = [
        _SEPARATOR,
        "  STRIX AUTO-DISCOVERY REPORT",
        _SEPARATOR,
        f"  Targets: {', '.join(result.targets) or '(none)'}",
        f"  Type:    {result.target_type}",
        f"  Time:    {result.discovery_time_seconds:.1f}s",
        _SEPARATOR,
    ]

    if result.target_type in ("source_code", "mixed"):
        lines.append("\n  SOURCE CODE")
        lines.append(f"  Languages:    {', '.join(result.languages) or 'unknown'}")
        lines.append(f"  Frameworks:   {', '.join(result.frameworks) or 'none detected'}")
        lines.append(f"  Docker:       {'yes' if result.has_dockerfile else 'no'}")
        lines.append(f"  Kubernetes:   {'yes' if result.has_k8s else 'no'}")
        lines.append(f"  Dep files:    {result.dependency_file_count}")

    if result.target_type in ("web", "network", "mixed"):
        lines.append("\n  NETWORK")
        lines.extend(
            f"    {p.get('port', '?'):>5}/tcp  {p.get('service', 'unknown')}"
            for p in result.open_ports[:15]
        )
        if not result.open_ports:
            lines.append("    (none found)")
        lines.append(f"  SMB:          {'yes' if result.has_smb else 'no'}")
        lines.append(f"  LDAP:         {'yes' if result.has_ldap else 'no'}")
        lines.append(f"  Kerberos:     {'yes' if result.has_kerberos else 'no'}")

    if result.target_type in ("web", "mixed"):
        lines.append("\n  WEB")
        tls_status = f"yes ({result.tls_version})" if result.has_tls else "NO — HTTP only"
        lines.append(f"  TLS:          {tls_status}")
        lines.append(f"  WAF:          {result.waf_type if result.has_waf else 'none detected'}")
        lines.append(f"  Technologies: {', '.join(result.technologies) or 'unknown'}")
        lines.append(f"  Subdomains:   {len(result.subdomains)} found")
        api_status = (
            "GraphQL" if result.has_graphql else "REST/other" if result.has_api else "none detected"
        )
        lines.append(f"  APIs:         {api_status}")
        if result.api_spec_url:
            lines.append(f"  API spec:     {result.api_spec_url}")
        if result.exposed_paths:
            lines.append(f"  EXPOSED:      {len(result.exposed_paths)} sensitive path(s) reachable")
            lines.extend(f"    {p}" for p in result.exposed_paths[:10])

    if result.cloud_provider:
        lines.append("\n  CLOUD")
        lines.append(f"  Provider:     {result.cloud_provider.upper()}")

    if result.has_smb or result.has_ldap or result.has_kerberos:
        lines.append("\n  ACTIVE DIRECTORY")
        lines.append("  Domain services detected — see NETWORK above.")

    lines.append(f"\n{_SEPARATOR}")
    return "\n".join(lines)
