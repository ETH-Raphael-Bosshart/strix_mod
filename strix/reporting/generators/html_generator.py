"""Generates a self-contained, portable HTML report from a PentestReport."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from strix.reporting.generators.highlighting import highlight_code
from strix.reporting.models import Severity


if TYPE_CHECKING:
    from strix.reporting.models import PentestReport

_TEMPLATE_DIR = Path(__file__).parent.parent / "templates"
# Canonical stylesheet lives with the claude-code backend (the only backend
# that currently produces structured reports) rather than under
# strix/reporting/ itself — read directly off disk, not imported as a Python
# module, so this stays a one-way dependency (backends -> reporting) with no
# import cycle.
_CSS_PATH = (
    Path(__file__).resolve().parents[2] / "backends" / "claude_code" / "report_style.css"
)

_COMPANY_NAME = "Strix Security"


class HTMLReportGenerator:
    """Renders a professional, single-file HTML pentest report."""

    def __init__(self) -> None:
        self._env = Environment(
            loader=FileSystemLoader(str(_TEMPLATE_DIR)),
            autoescape=select_autoescape(["html"]),
        )
        self._env.filters["highlight_code"] = highlight_code

    def generate(self, report: PentestReport, output_path: str) -> str:
        html = self.render_html(report)
        Path(output_path).write_text(html, encoding="utf-8")
        return output_path

    def render_html(self, report: PentestReport) -> str:
        template = self._env.get_template("report.html.j2")
        return template.render(**self._context(report))

    @staticmethod
    def _context(report: PentestReport) -> dict[str, Any]:
        findings_by_severity = {
            sev.value: [f for f in report.findings if f.severity == sev]
            for sev in (
                Severity.CRITICAL,
                Severity.HIGH,
                Severity.MEDIUM,
                Severity.LOW,
                Severity.INFO,
            )
        }
        compliance_scores = dict(report.compliance_score)
        toc_sections = [("sec-exec", "Executive Summary")]
        if compliance_scores:
            toc_sections.append(("sec-compliance", "Compliance Overview"))
        toc_sections.append(("sec-scope", "Scope & Methodology"))
        toc_sections.append(("sec-findings", "Detailed Findings"))
        for sev in (
            Severity.CRITICAL,
            Severity.HIGH,
            Severity.MEDIUM,
            Severity.LOW,
            Severity.INFO,
        ):
            if findings_by_severity[sev.value]:
                toc_sections.append((f"sec-findings-{sev.value.lower()}", sev.value, True))
        if report.phases:
            toc_sections.append(("sec-timeline", "Scan Timeline"))
        if report.retest_comparison:
            toc_sections.append(("sec-retest", "Retest Comparison"))
        toc_sections.append(("sec-appendix", "Appendix"))

        return {
            "report": report,
            "findings_by_severity": findings_by_severity,
            "compliance_scores": compliance_scores,
            "toc_sections": toc_sections,
            "company_name": _COMPANY_NAME,
            "css": _CSS_PATH.read_text(encoding="utf-8"),
        }
