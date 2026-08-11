"""Core data models for audit-grade findings and compliance-mapped reports."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Informational"

    @classmethod
    def from_cvss_severity(cls, value: str) -> Severity:
        """Map the ``cvss`` package's lowercase severity ("none"/"low"/...) to this enum."""
        return {
            "none": cls.INFO,
            "low": cls.LOW,
            "medium": cls.MEDIUM,
            "high": cls.HIGH,
            "critical": cls.CRITICAL,
        }.get(value.lower(), cls.INFO)


class FindingStatus(StrEnum):
    CONFIRMED = "Confirmed"
    UNCONFIRMED = "Unconfirmed"
    FALSE_POSITIVE = "False Positive"
    REMEDIATED = "Remediated"


class ComplianceFramework(StrEnum):
    SOC2 = "SOC2"
    ISO27001 = "ISO27001"


@dataclass
class Evidence:
    """Proof that a finding exists."""

    id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    type: str = ""  # "screenshot", "request_response", "terminal_output", "code_snippet"
    data: str = ""  # base64 image, or text
    caption: str = ""
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class Remediation:
    """How to fix the finding."""

    summary: str = ""
    steps: list[str] = field(default_factory=list)
    effort: str = ""  # "Low", "Medium", "High"
    priority: str = ""  # "Immediate", "Short-term", "Long-term"
    references: list[str] = field(default_factory=list)


@dataclass
class CVSSScore:
    """A computed CVSS 3.1 score, always derived from the vector — never hand-entered.

    Computed via the ``cvss`` PyPI package (see ``compliance/cvss_calculator.py``),
    the same library the agent-graph backend's ``create_vulnerability_report``
    tool already uses — one canonical implementation instead of a second
    hand-rolled formula.
    """

    score: float = 0.0
    vector: str = ""
    severity: Severity = Severity.INFO

    attack_vector: str = ""  # N, A, L, P
    attack_complexity: str = ""  # L, H
    privileges_required: str = ""  # N, L, H
    user_interaction: str = ""  # N, R
    scope: str = ""  # U, C
    confidentiality: str = ""  # N, L, H
    integrity: str = ""  # N, L, H
    availability: str = ""  # N, L, H


@dataclass
class ComplianceMapping:
    """Maps a finding to a single compliance control."""

    framework: ComplianceFramework = ComplianceFramework.SOC2
    control_id: str = ""  # e.g. "CC6.1", "A.8.24"
    control_name: str = ""
    requirement: str = ""


@dataclass
class Finding:
    """A single security finding."""

    id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    title: str = ""
    description: str = ""
    impact: str = ""
    technical_analysis: str = ""
    status: FindingStatus = FindingStatus.CONFIRMED

    # Categorization — freeform category/CWE/CVE feed the compliance mappers'
    # keyword matching; there's no reliable way to auto-derive an OWASP
    # category offline, so unlike the spec this is intentionally not tracked.
    category: str = ""
    cwe_id: str = ""
    cve_id: str = ""

    # Location
    target: str = ""
    endpoint: str = ""
    method: str = ""
    parameter: str = ""

    # Technical
    cvss: CVSSScore = field(default_factory=CVSSScore)
    evidence: list[Evidence] = field(default_factory=list)
    remediation: Remediation = field(default_factory=Remediation)

    # Compliance
    compliance_mappings: list[ComplianceMapping] = field(default_factory=list)

    # Metadata
    discovered_by: str = "claude"  # plugin/tool name, e.g. "testssl", "dalfox"
    discovered_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    # PoC
    poc_description: str = ""
    poc_code: str = ""

    @property
    def severity(self) -> Severity:
        """Severity is always derived from the CVSS score — never entered directly."""
        return self.cvss.severity

    def to_summary_dict(self) -> dict[str, Any]:
        """Abbreviated shape for the collector's live autosave snapshot."""
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.value,
            "cvss_score": self.cvss.score,
            "target": self.target,
            "discovered_by": self.discovered_by,
        }

    def to_dict(self) -> dict[str, Any]:
        """Full-fidelity shape for the JSON report export.

        Built explicitly rather than via ``dataclasses.asdict()``: ``asdict``
        only serializes dataclass fields, silently dropping ``severity``
        (a ``@property`` derived from ``cvss.severity``, not a stored field).
        """
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "impact": self.impact,
            "technical_analysis": self.technical_analysis,
            "status": self.status.value,
            "severity": self.severity.value,
            "category": self.category,
            "cwe_id": self.cwe_id,
            "cve_id": self.cve_id,
            "target": self.target,
            "endpoint": self.endpoint,
            "method": self.method,
            "parameter": self.parameter,
            "cvss": {
                "score": self.cvss.score,
                "vector": self.cvss.vector,
                "severity": self.cvss.severity.value,
            },
            "evidence": [
                {"id": e.id, "type": e.type, "data": e.data, "caption": e.caption}
                for e in self.evidence
            ],
            "remediation": {
                "summary": self.remediation.summary,
                "steps": self.remediation.steps,
                "effort": self.remediation.effort,
                "priority": self.remediation.priority,
                "references": self.remediation.references,
            },
            "compliance_mappings": [
                {
                    "framework": m.framework.value,
                    "control_id": m.control_id,
                    "control_name": m.control_name,
                    "requirement": m.requirement,
                }
                for m in self.compliance_mappings
            ],
            "discovered_by": self.discovered_by,
            "discovered_at": self.discovered_at.isoformat(),
            "poc_description": self.poc_description,
            "poc_code": self.poc_code,
        }


@dataclass
class RawToolCall:
    """One raw tool invocation, kept for the report's appendix.

    Truncated by the collector before storage — this is audit-trail context
    for the appendix, not a full transcript.
    """

    id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    tool: str = ""
    summary: str = ""  # short human-readable description, e.g. "testssl www.example.com:443"
    output: str = ""
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class ScanPhase:
    """One phase of the pentest, for the report's methodology/timeline section."""

    name: str = ""  # "Reconnaissance", "Vulnerability Assessment", ...
    status: str = "Pending"  # "Pending", "Running", "Completed"
    started_at: datetime | None = None
    completed_at: datetime | None = None
    plugins_used: list[str] = field(default_factory=list)


@dataclass
class PentestReport:
    """The complete, aggregated pentest report."""

    id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    target: str = ""

    generated_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    classification: str = "CONFIDENTIAL"

    in_scope: list[str] = field(default_factory=list)
    start_date: datetime | None = None
    end_date: datetime | None = None

    methodology: str = "OWASP Testing Guide v4.2, PTES, NIST SP 800-115"
    standards: list[str] = field(default_factory=lambda: ["OWASP Top 10 2021"])

    findings: list[Finding] = field(default_factory=list)
    phases: list[ScanPhase] = field(default_factory=list)

    # Appendix: raw tool output + the scan configuration that produced this
    # report, additive and populated only when the caller wires it up.
    raw_tool_output: list[RawToolCall] = field(default_factory=list)
    scan_config: dict[str, Any] = field(default_factory=dict)

    # Populated only for a --retest run: {"baseline_run_id", "fixed": [...],
    # "persisting": [...], "new": [...]} — see run_history.compare_findings().
    retest_comparison: dict[str, Any] | None = None

    total_findings: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0

    overall_risk_rating: str = "Low"
    risk_score: float = 0.0  # 0-100

    compliance_frameworks: list[ComplianceFramework] = field(default_factory=list)
    compliance_score: dict[str, float] = field(default_factory=dict)

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)
        self._recalculate_stats()

    def to_dict(self) -> dict[str, Any]:
        """Full-fidelity shape for the JSON report export — see ``Finding.to_dict``."""
        return {
            "id": self.id,
            "target": self.target,
            "generated_at": self.generated_at.isoformat(),
            "classification": self.classification,
            "in_scope": self.in_scope,
            "start_date": self.start_date.isoformat() if self.start_date else None,
            "end_date": self.end_date.isoformat() if self.end_date else None,
            "methodology": self.methodology,
            "standards": self.standards,
            "findings": [f.to_dict() for f in self.findings],
            "phases": [
                {
                    "name": p.name,
                    "status": p.status,
                    "started_at": p.started_at.isoformat() if p.started_at else None,
                    "completed_at": p.completed_at.isoformat() if p.completed_at else None,
                    "plugins_used": p.plugins_used,
                }
                for p in self.phases
            ],
            "total_findings": self.total_findings,
            "critical_count": self.critical_count,
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "low_count": self.low_count,
            "info_count": self.info_count,
            "overall_risk_rating": self.overall_risk_rating,
            "risk_score": self.risk_score,
            "compliance_frameworks": [f.value for f in self.compliance_frameworks],
            "compliance_score": self.compliance_score,
            "scan_config": self.scan_config,
            "retest_comparison": self.retest_comparison,
            "raw_tool_output": [
                {
                    "id": r.id,
                    "tool": r.tool,
                    "summary": r.summary,
                    "output": r.output,
                    "timestamp": r.timestamp.isoformat(),
                }
                for r in self.raw_tool_output
            ],
        }

    def _recalculate_stats(self) -> None:
        self.total_findings = len(self.findings)
        self.critical_count = sum(1 for f in self.findings if f.severity == Severity.CRITICAL)
        self.high_count = sum(1 for f in self.findings if f.severity == Severity.HIGH)
        self.medium_count = sum(1 for f in self.findings if f.severity == Severity.MEDIUM)
        self.low_count = sum(1 for f in self.findings if f.severity == Severity.LOW)
        self.info_count = sum(1 for f in self.findings if f.severity == Severity.INFO)

        weights = {
            Severity.CRITICAL: 10,
            Severity.HIGH: 7,
            Severity.MEDIUM: 4,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }
        total_weight = sum(weights[f.severity] for f in self.findings)
        self.risk_score = min(total_weight * 2, 100)

        if self.risk_score >= 80:
            self.overall_risk_rating = "Critical"
        elif self.risk_score >= 60:
            self.overall_risk_rating = "High"
        elif self.risk_score >= 30:
            self.overall_risk_rating = "Medium"
        else:
            self.overall_risk_rating = "Low"
