"""Maps findings to ISO/IEC 27001:2022 Annex A controls.

Same caveat as ``soc2_mapper.py``: a keyword-based starting point, not a
certified compliance assessment.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from strix.reporting.models import ComplianceFramework, ComplianceMapping


if TYPE_CHECKING:
    from strix.reporting.models import Finding

ISO27001_CONTROLS: dict[str, dict[str, object]] = {
    "A.8.5": {
        "name": "Secure authentication",
        "description": "Secure authentication technologies and procedures shall be implemented.",
        "keywords": ["broken authentication", "missing mfa", "weak password", "session fixation"],
    },
    "A.8.9": {
        "name": "Configuration management",
        "description": (
            "Configurations, including security configurations, of hardware, software, "
            "services and networks shall be established, documented, and monitored."
        ),
        "keywords": ["default configuration", "misconfiguration", "exposed service"],
    },
    "A.8.10": {
        "name": "Deletion of information",
        "description": "Information shall be deleted when no longer required.",
        "keywords": ["data retention", "hardcoded secret"],
    },
    "A.8.11": {
        "name": "Data masking",
        "description": "Data masking shall be used in accordance with the access-control policy.",
        "keywords": ["pii exposure", "sensitive data in logs", "pii leakage"],
    },
    "A.8.12": {
        "name": "Data leakage prevention",
        "description": "Measures shall be applied to prevent data leakage.",
        "keywords": ["data exfiltration", "ssrf", "information disclosure"],
    },
    "A.8.15": {
        "name": "Logging",
        "description": (
            "Logs that record activities, exceptions, faults and other relevant "
            "events shall be produced, stored, protected and analysed."
        ),
        "keywords": ["missing logging", "log injection", "insufficient monitoring"],
    },
    "A.8.16": {
        "name": "Monitoring activities",
        "description": (
            "Networks, systems and applications shall be monitored for anomalous behaviour."
        ),
        "keywords": ["no monitoring", "waf bypass"],
    },
    "A.8.20": {
        "name": "Networks security",
        "description": "Networks and network services shall be secured.",
        "keywords": ["missing tls", "weak cipher", "open port", "ssl"],
    },
    "A.8.22": {
        "name": "Segregation of networks",
        "description": (
            "Groups of information services, users and information systems "
            "shall be segregated on networks."
        ),
        "keywords": ["flat network", "lateral movement", "network segmentation"],
    },
    "A.8.24": {
        "name": "Use of cryptography",
        "description": "Rules for the use of cryptography shall be defined and implemented.",
        "keywords": ["weak encryption", "missing encryption", "key management", "certificate"],
    },
    "A.8.26": {
        "name": "Application security requirements",
        "description": (
            "Information security requirements shall be identified, specified "
            "and approved when developing applications."
        ),
        "keywords": ["missing security requirements", "insecure design"],
    },
    "A.8.28": {
        "name": "Secure coding",
        "description": "Secure coding principles shall be applied to software development.",
        "keywords": [
            "injection", "xss", "cross-site scripting", "csrf", "insecure deserialization",
            "buffer overflow", "sql injection", "command injection", "rce", "remote code execution",
        ],
    },
    "A.8.29": {
        "name": "Security testing in development and acceptance",
        "description": (
            "Security testing processes shall be defined and implemented in the "
            "development life cycle."
        ),
        "keywords": ["missing security testing", "no pentesting", "no code review"],
    },
    "A.8.30": {
        "name": "Outsourced development",
        "description": (
            "The organization shall direct, monitor and review outsourced system development."
        ),
        "keywords": [
            "supply chain", "third-party risk", "dependency vulnerabilit", "known vulnerable",
        ],
    },
    "A.8.31": {
        "name": "Separation of development, test and production environments",
        "description": (
            "Development, test and production environments shall be separated and secured."
        ),
        "keywords": ["prod data in test", "environment separation"],
    },
    "A.9.4": {
        "name": "Access to source code",
        "description": (
            "Read and write access to source code, development tools and software "
            "libraries shall be appropriately managed."
        ),
        "keywords": ["source code leak", "unauthorized repository access", "hardcoded secret"],
    },
}


def _search_text(finding: Finding) -> str:
    return f"{finding.category} {finding.title} {finding.description} {finding.cwe_id}".lower()


class ISO27001Mapper:
    """Maps findings to ISO/IEC 27001:2022 Annex A controls."""

    def map_finding(self, finding: Finding) -> list[ComplianceMapping]:
        text = _search_text(finding)
        mappings = []
        for control_id, control in ISO27001_CONTROLS.items():
            keywords = control["keywords"]
            assert isinstance(keywords, list)
            if any(keyword in text for keyword in keywords):
                mappings.append(
                    ComplianceMapping(
                        framework=ComplianceFramework.ISO27001,
                        control_id=control_id,
                        control_name=str(control["name"]),
                        requirement=str(control["description"]),
                    )
                )
        return mappings

    def calculate_compliance_score(self, findings: list[Finding]) -> float:
        all_controls = set(ISO27001_CONTROLS.keys())
        violated = {
            m.control_id
            for f in findings
            for m in f.compliance_mappings
            if m.framework == ComplianceFramework.ISO27001
        }
        if not all_controls:
            return 100.0
        return (len(all_controls - violated) / len(all_controls)) * 100
