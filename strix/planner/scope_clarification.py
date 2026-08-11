"""Phase 2: ask targeted questions based on discovery results."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from .discovery import DiscoveryResult


_SCAN_DEPTHS = ("quick", "standard", "deep")


@dataclass
class ScopeDecision:
    """The user's answers to the scope-clarification questions."""

    test_subdomains: bool = False
    test_tls: bool = True
    test_cloud: bool = False
    test_ad: bool = False
    test_exploits: bool = False
    test_exfiltration: bool = False
    test_graphql: bool = False
    test_api: bool = False
    test_exposed_files: bool = False
    scan_depth: str = "standard"
    # "username:password:role" as entered, blank if the operator has none to
    # offer for authenticated testing.
    test_credentials: str = ""
    aws_profile: str = ""
    out_of_scope: list[str] = field(default_factory=list)


def generate_questions(result: DiscoveryResult) -> list[dict[str, Any]]:
    """Generate targeted questions based on what auto-discovery actually found.

    Every question is either multiple-choice (``"options"``, picked via
    ``choices=`` in ``cli_flow.py``'s ``Prompt.ask``) or free text
    (``"free_text": True``, no ``choices=`` restriction) — the two shapes
    ``run_plan_flow`` knows how to render.
    """
    questions: list[dict[str, Any]] = []
    is_web = result.target_type in ("web", "mixed")
    is_network = result.target_type in ("web", "network", "mixed")

    if result.subdomains and len(result.subdomains) > 3:
        questions.append(
            {
                "id": "subdomains",
                "question": f"Found {len(result.subdomains)} subdomains. Include them in scope?",
                "options": ["Yes, test all", "Only main domain"],
                "default": "Yes, test all",
                "context": f"Examples: {', '.join(result.subdomains[:5])}",
            }
        )

    if result.has_tls:
        tls_label = result.tls_version or "(version unknown)"
        questions.append(
            {
                "id": "tls",
                "question": f"TLS {tls_label} detected. Run a deep TLS/SSL audit?",
                "options": ["Yes", "Skip"],
                "default": "Yes",
            }
        )
    elif is_web:
        questions.append(
            {
                "id": "tls",
                "question": (
                    "No TLS detected (HTTP only) — that's already a finding. "
                    "Continue with web tests?"
                ),
                "options": ["Yes", "No"],
                "default": "Yes",
            }
        )

    if result.has_graphql:
        questions.append(
            {
                "id": "graphql",
                "question": "GraphQL endpoint detected. Test it (introspection, injection)?",
                "options": ["Yes", "Skip"],
                "default": "Yes",
            }
        )

    if result.has_api and not result.has_graphql:
        questions.append(
            {
                "id": "api",
                "question": "An API surface was detected. Test it (enumeration, fuzzing)?",
                "options": ["Yes", "Skip"],
                "default": "Yes",
                "context": result.api_spec_url or "",
            }
        )

    if result.exposed_paths:
        questions.append(
            {
                "id": "exposed",
                "question": (
                    f"{len(result.exposed_paths)} potentially sensitive path(s) are "
                    "reachable. Investigate them?"
                ),
                "options": ["Yes", "Skip"],
                "default": "Yes",
                "context": ", ".join(result.exposed_paths[:5]),
            }
        )

    if result.cloud_provider:
        questions.append(
            {
                "id": "cloud",
                "question": (
                    f"{result.cloud_provider.upper()} hosting detected. "
                    "Test cloud config (requires credentials)?"
                ),
                "options": ["Yes", "No"],
                "default": "No",
            }
        )
        questions.append(
            {
                "id": "aws_profile",
                "question": (
                    "AWS profile name for cloud testing (must already be configured via "
                    "`aws configure` on this host)"
                ),
                "free_text": True,
                "default": "",
            }
        )

    if result.has_smb or result.has_ldap or result.has_kerberos:
        questions.append(
            {
                "id": "ad",
                "question": "Active Directory services detected. Test AD security?",
                "options": ["Yes", "Unauthenticated only", "Skip"],
                "default": "Unauthenticated only",
            }
        )

    if is_web:
        questions.append(
            {
                "id": "credentials",
                "question": (
                    "Test credentials for authenticated testing? "
                    "(format: username:password:role — leave blank to skip)"
                ),
                "free_text": True,
                "default": "",
            }
        )

    questions.append(
        {
            "id": "exploits",
            "question": "Run active exploits (Metasploit, Impacket) on confirmed vulnerabilities?",
            "options": ["Yes", "No — report only"],
            "default": "No — report only",
        }
    )

    questions.append(
        {
            "id": "exfiltration",
            "question": "Test data exfiltration paths (DNS tunneling, egress ports)?",
            "options": ["Yes", "No"],
            "default": "Yes",
        }
    )

    if is_network:
        questions.append(
            {
                "id": "out_of_scope",
                "question": (
                    "Any paths/subdomains that must stay OUT of scope? "
                    "(comma-separated, leave blank for none)"
                ),
                "free_text": True,
                "default": "",
            }
        )

    questions.append(
        {
            "id": "scan_depth",
            "question": "Scan depth?",
            "options": list(_SCAN_DEPTHS),
            "default": "standard",
            "context": "quick ~10-15min, standard ~30-60min, deep ~1-3h",
        }
    )

    return questions


def apply_answers(questions: list[dict[str, Any]], answers: dict[str, str]) -> ScopeDecision:
    """Convert the user's raw answers into a ScopeDecision."""
    scope = ScopeDecision()
    for q in questions:
        answer = answers.get(q["id"], q["default"])
        if q["id"] == "subdomains":
            scope.test_subdomains = answer == "Yes, test all"
        elif q["id"] == "tls":
            scope.test_tls = answer != "Skip"
        elif q["id"] == "graphql":
            scope.test_graphql = answer == "Yes"
        elif q["id"] == "api":
            scope.test_api = answer == "Yes"
        elif q["id"] == "exposed":
            scope.test_exposed_files = answer == "Yes"
        elif q["id"] == "cloud":
            scope.test_cloud = answer == "Yes"
        elif q["id"] == "aws_profile":
            scope.aws_profile = answer.strip()
        elif q["id"] == "ad":
            scope.test_ad = answer != "Skip"
        elif q["id"] == "credentials":
            scope.test_credentials = answer.strip()
        elif q["id"] == "exploits":
            scope.test_exploits = answer == "Yes"
        elif q["id"] == "exfiltration":
            scope.test_exfiltration = answer == "Yes"
        elif q["id"] == "out_of_scope":
            scope.out_of_scope = [p.strip() for p in answer.split(",") if p.strip()]
        elif q["id"] == "scan_depth" and answer in _SCAN_DEPTHS:
            scope.scan_depth = answer
    return scope
