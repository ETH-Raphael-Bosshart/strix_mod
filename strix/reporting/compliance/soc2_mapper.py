"""Maps findings to SOC2 Trust Services Criteria.

Nothing like this existed anywhere in the codebase before (verified by
grepping the whole tree). This keyword-based mapping is a reasonable starting
point, not a certified compliance assessment — it looks for control-relevant
terms in the finding's category/CWE/title/description, the same heuristic
approach used for the ISO27001 mapper.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from strix.reporting.models import ComplianceFramework, ComplianceMapping


if TYPE_CHECKING:
    from strix.reporting.models import Finding

SOC2_CONTROLS: dict[str, dict[str, object]] = {
    "CC6.1": {
        "name": "Logical and Physical Access Controls",
        "description": (
            "The entity implements logical access security software, infrastructure, "
            "and architectures over protected information assets."
        ),
        "keywords": [
            "broken authentication", "missing mfa", "weak password", "session management",
            "session fixation", "authentication bypass",
        ],
    },
    "CC6.2": {
        "name": "Access Removal",
        "description": (
            "Prior to issuing system credentials, access is authorized and removed on termination."
        ),
        "keywords": [
            "idor", "privilege escalation", "unauthorized access", "broken access control",
        ],
    },
    "CC6.3": {
        "name": "Access Credentials",
        "description": (
            "Access credentials are created, changed, and removed based on roles "
            "and responsibilities."
        ),
        "keywords": [
            "credential stuffing", "weak credentials", "default credentials", "hardcoded secret",
        ],
    },
    "CC6.6": {
        "name": "Encryption",
        "description": (
            "The entity implements logical access security measures to protect "
            "against threats from outside its system boundaries."
        ),
        "keywords": [
            "missing tls", "weak cipher", "unencrypted", "missing hsts", "ssl", "certificate",
        ],
    },
    "CC6.7": {
        "name": "Transmission of Data",
        "description": (
            "The entity restricts the transmission, movement, and removal of information."
        ),
        "keywords": [
            "sensitive data exposure", "pii leakage", "cleartext", "information disclosure",
        ],
    },
    "CC7.1": {
        "name": "Detection of Security Events",
        "description": (
            "The entity implements detection and monitoring procedures to identify security events."
        ),
        "keywords": ["missing logging", "insufficient monitoring", "waf bypass"],
    },
    "CC7.2": {
        "name": "Incident Response",
        "description": (
            "The entity monitors system components for anomalies indicative of security incidents."
        ),
        "keywords": [
            "rce", "remote code execution", "sql injection", "command injection", "deserialization",
        ],
    },
    "CC8.1": {
        "name": "Change Management",
        "description": (
            "The entity authorizes, designs, develops, configures, tests, approves, "
            "and implements changes to infrastructure, data, and software."
        ),
        "keywords": [
            "dependency vulnerabilit", "outdated software", "supply chain", "known vulnerable",
        ],
    },
}


def _search_text(finding: Finding) -> str:
    return f"{finding.category} {finding.title} {finding.description} {finding.cwe_id}".lower()


class SOC2Mapper:
    """Maps findings to SOC2 controls."""

    def map_finding(self, finding: Finding) -> list[ComplianceMapping]:
        """Return the SOC2 controls this finding is relevant to."""
        text = _search_text(finding)
        mappings = []
        for control_id, control in SOC2_CONTROLS.items():
            keywords = control["keywords"]
            assert isinstance(keywords, list)
            if any(keyword in text for keyword in keywords):
                mappings.append(
                    ComplianceMapping(
                        framework=ComplianceFramework.SOC2,
                        control_id=control_id,
                        control_name=str(control["name"]),
                        requirement=str(control["description"]),
                    )
                )
        return mappings

    def calculate_compliance_score(self, findings: list[Finding]) -> float:
        """Percentage of SOC2 controls with no mapped finding against them."""
        all_controls = set(SOC2_CONTROLS.keys())
        violated = {
            m.control_id
            for f in findings
            for m in f.compliance_mappings
            if m.framework == ComplianceFramework.SOC2
        }
        if not all_controls:
            return 100.0
        return (len(all_controls - violated) / len(all_controls)) * 100
