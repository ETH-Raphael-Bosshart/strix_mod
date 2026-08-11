"""Phase 3: select plugins based on discovery + scope decisions."""

from __future__ import annotations

from typing import TYPE_CHECKING

from strix.plugins.registry import PluginRegistry


if TYPE_CHECKING:
    from .discovery import DiscoveryResult
    from .scope_clarification import ScopeDecision


_WEB_FRAMEWORKS = {"fastapi", "flask", "django", "express", "rails"}


def select_plugins(result: DiscoveryResult, scope: ScopeDecision) -> list[str]:
    """Return the plugin names to enable, based on discovery findings and scope answers."""
    PluginRegistry.discover()
    selected: list[str] = []
    is_web = result.target_type in ("web", "mixed")
    is_network = result.target_type in ("web", "network", "mixed")
    is_source = result.target_type in ("source_code", "mixed")

    if is_network:
        selected.append("theharvester")
        if result.subdomains or scope.test_subdomains:
            selected.append("amass")
        selected.append("shodan")

    if is_web:
        selected += ["feroxbuster", "dalfox", "kiterunner"]

    # No dedicated GraphQL/JWT/API plugin exists in the registry today —
    # kiterunner (endpoint enumeration) and dalfox (injection/XSS fuzzing)
    # are the closest available tools, so a confirmed API/GraphQL surface
    # routes to those regardless of the coarse web/network/mixed bucket
    # above (e.g. an API found on a target discovery otherwise classified
    # as "network").
    if scope.test_graphql or scope.test_api:
        selected += ["kiterunner", "dalfox"]

    if scope.test_exposed_files:
        selected.append("feroxbuster")

    if scope.test_tls and result.has_tls:
        selected += ["testssl", "sslyze", "securityheaders"]
    elif scope.test_tls and is_web:
        selected.append("securityheaders")

    if scope.test_exfiltration:
        selected += ["dns_exfil", "network_ingress"]

    if scope.test_cloud and result.cloud_provider:
        selected.append("prowler")
        if result.has_k8s:
            selected.append("kubehunter")

    if scope.test_ad and (result.has_smb or result.has_ldap):
        selected += ["netexec", "bloodhound"]

    if scope.test_exploits:
        selected += ["metasploit", "impacket"]

    if is_source and _WEB_FRAMEWORKS.intersection(result.frameworks):
        selected.append("securityheaders")

    available = set(PluginRegistry.all().keys())
    return list(dict.fromkeys(p for p in selected if p in available))
