"""Host-side markdown report for the Claude Code backend, plus structured
findings collection for SOC2/ISO27001-mapped HTML/PDF/JSON exports.

The markdown file stays deliberately independent of
``strix.report.state.ReportState`` (see the module-level rationale that used
to live here: Claude Code is a single agent, no telemetry/SARIF/multi-agent
dedup to wire up — a flat markdown file is the simplest thing a solo
CLI-driven run needs). Structured findings are a separate, additive concern:
every confirmed vulnerability is *also* turned into a
``strix.reporting.models.Finding``, mapped to SOC2/ISO27001 controls, and
handed to a ``ReportCollector`` — feeding ``--report-format``/``--compliance``
exports without touching the markdown path at all.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime
from typing import TYPE_CHECKING, Any

from strix.reporting.compliance.cvss_calculator import calculate_cvss
from strix.reporting.compliance.iso27001_mapper import ISO27001Mapper
from strix.reporting.compliance.soc2_mapper import SOC2Mapper
from strix.reporting.models import Finding, Remediation

from .run_history import infer_phase


if TYPE_CHECKING:
    from pathlib import Path

    from strix.reporting.collector import ReportCollector
    from strix.reporting.models import PentestReport

    from .run_history import RunRecord

logger = logging.getLogger(__name__)

_SOC2_MAPPER = SOC2Mapper()
_ISO27001_MAPPER = ISO27001Mapper()


class ReportManager:
    def __init__(
        self,
        path: Path | None = None,
        collector: ReportCollector | None = None,
        run_record: RunRecord | None = None,
        *,
        backend_label: str = "Strix Claude Code",
        default_discovered_by: str = "claude",
    ) -> None:
        self._path = path
        self._collector = collector
        self._run_record = run_record
        self._current_phase: str | None = None
        self._backend_label = backend_label
        self._default_discovered_by = default_discovered_by

    def set_path(self, path: Path) -> None:
        self._path = path

    def _ensure_header(self) -> None:
        if self._path is None or self._path.exists():
            return
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")  # noqa: DTZ005 (local time, human-facing)
        header = f"""# Security Assessment Report

**Generated:** {now}
**Backend:** {self._backend_label}

---
"""
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.write_text(header)

    def write(self, arguments: dict[str, Any]) -> str:
        if not self._path:
            return "Error: no report file configured"
        content = arguments.get("content", "")
        section = arguments.get("section", "findings")

        headers = {
            "executive_summary": "\n## Executive Summary\n\n",
            "findings": "\n## Findings\n\n",
            "reconnaissance": "\n## Reconnaissance\n\n",
            "methodology": "\n## Methodology\n\n",
            "appendix": "\n## Appendix\n\n",
        }

        self._ensure_header()
        existing = self._path.read_text()
        section_header = headers.get(section, "\n")
        if section != "findings" and section_header.strip() not in existing:
            content = section_header + content
        else:
            content = "\n" + content

        self._path.write_text(existing + content)
        return f"Appended to report: {self._path}"

    def read(self) -> str:
        if not self._path or not self._path.exists():
            return "Report does not exist yet."
        return self._path.read_text()

    def set_scan_config(self, config: dict[str, Any]) -> None:
        """Record the scan configuration (mode, plugins, targets) for the
        report's appendix. No-op when no collector is attached (no
        --report-format was requested)."""
        if self._collector is not None:
            self._collector.set_scan_config(config)

    def record_tool_call(
        self, tool: str, summary: str, output: str, args: dict[str, Any] | None = None
    ) -> None:
        """Feed one tool call's output into the report's appendix (no-op when
        no collector is attached) and into the run-history progress record
        (no-op when no run_record is attached)."""
        phase = infer_phase(tool, args)
        if self._collector is not None:
            self._collector.add_raw_output(tool, summary, output)
            # Same phase signal that drives the run-history progress chips
            # also drives report.phases (the PDF/dashboard "Scan Timeline"),
            # which otherwise never gets populated for claude-code-backend
            # runs — start/complete_phase() previously had no caller at all.
            if phase and phase != self._current_phase:
                if self._current_phase is not None:
                    self._collector.complete_phase(self._current_phase)
                self._collector.start_phase(phase)
                self._current_phase = phase
        if self._run_record is not None:
            self._run_record.set_last_action(summary)
            self._run_record.touch_phase(phase)

    def create_vulnerability(self, arguments: dict[str, Any]) -> str:
        if not self._path:
            return "Error: no report file configured"

        title = arguments.get("title", "")
        self._ensure_header()
        existing = self._path.read_text()
        if f"### {title}" in existing:
            return f"Duplicate skipped: {title}"

        cvss = calculate_cvss(
            {
                "attack_vector": arguments.get("attack_vector", "N"),
                "attack_complexity": arguments.get("attack_complexity", "L"),
                "privileges_required": arguments.get("privileges_required", "N"),
                "user_interaction": arguments.get("user_interaction", "N"),
                "scope": arguments.get("scope", "U"),
                "confidentiality": arguments.get("confidentiality", "H"),
                "integrity": arguments.get("integrity", "H"),
                "availability": arguments.get("availability", "N"),
            }
        )

        endpoint_line = (
            f"**Endpoint:** {arguments.get('endpoint')}\n" if arguments.get("endpoint") else ""
        )
        method_line = (
            f"**Method:** {arguments.get('method')}\n" if arguments.get("method") else ""
        )

        entry = f"""
### {title}

**Severity:** {cvss.severity.value.upper()} ({cvss.score:.1f})
**CVSS Vector:** `{cvss.vector}`
**Target:** {arguments.get('target', '')}
{endpoint_line}{method_line}
#### Description
{arguments.get('description', '')}

#### Impact
{arguments.get('impact', '')}

#### Technical Analysis
{arguments.get('technical_analysis', '')}

#### Proof of Concept
{arguments.get('poc_description', '')}

```
{arguments.get('poc_script_code', '')}
```

#### Remediation
{arguments.get('remediation_steps', '')}

---
"""

        if "## Findings" not in existing:
            existing += "\n## Findings\n"
        self._path.write_text(existing + entry)

        if self._collector is not None:
            finding = Finding(
                title=title,
                description=arguments.get("description", ""),
                impact=arguments.get("impact", ""),
                technical_analysis=arguments.get("technical_analysis", ""),
                category=arguments.get("category", ""),
                cwe_id=arguments.get("cwe_id", ""),
                cve_id=arguments.get("cve_id", ""),
                target=arguments.get("target", ""),
                endpoint=arguments.get("endpoint", ""),
                method=arguments.get("method", ""),
                cvss=cvss,
                remediation=Remediation(summary=arguments.get("remediation_steps", "")),
                discovered_by=arguments.get("discovered_by") or self._default_discovered_by,
                poc_description=arguments.get("poc_description", ""),
                poc_code=arguments.get("poc_script_code", ""),
            )
            finding.compliance_mappings = (
                _SOC2_MAPPER.map_finding(finding) + _ISO27001_MAPPER.map_finding(finding)
            )
            self._collector.add_finding(finding)

        if self._run_record is not None:
            self._run_record.bump_finding(
                severity=cvss.severity.value,
                title=title,
                target=arguments.get("target", ""),
                cwe_id=arguments.get("cwe_id", ""),
            )
            self._run_record.set_last_action(f"create_vulnerability_report: {title}")

        return (
            f"Vulnerability recorded: {title} "
            f"({cvss.severity.value.upper()}, CVSS {cvss.score:.1f})"
        )

    def finish(self, arguments: dict[str, Any]) -> str:
        if not self._path:
            return "Error: no report file configured"

        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")  # noqa: DTZ005 (local time, human-facing)
        sections = f"""

# Executive Summary

{arguments.get('executive_summary', '')}

# Methodology

{arguments.get('methodology', '')}

# Technical Analysis

{arguments.get('technical_analysis', '')}

# Recommendations

{arguments.get('recommendations', '')}

---

*Report Completed: {now}*
"""

        self._ensure_header()
        existing = self._path.read_text()
        self._path.write_text(existing + sections)

        if self._run_record is not None:
            self._run_record.mark_finish_scan_called()

        return f"Scan finalized. Report: {self._path}"

    def finalize_collector(self) -> PentestReport | None:
        """Finalize the structured report and compute compliance scores, if a
        collector is attached. Returns ``None`` when ``--report-format``/
        ``--compliance`` weren't requested (no collector was ever created)."""
        if self._collector is None:
            return None
        report = self._collector.finalize()
        report.compliance_score["SOC2"] = _SOC2_MAPPER.calculate_compliance_score(report.findings)
        report.compliance_score["ISO27001"] = _ISO27001_MAPPER.calculate_compliance_score(
            report.findings
        )
        return report


def salvage_incomplete_report(
    report: ReportManager,
    history_record: RunRecord | None,
    tail_text: str,
    *,
    retries: int = 3,
    backoff_seconds: float = 0.5,
) -> bool:
    """Best-effort executive summary when the CLI ended without a successful
    ``finish_scan`` call reaching us.

    The most common cause is the in-process MCP bridge (reached by the
    sandboxed CLI over the docker bridge network) dropping the final tool
    call under transient load — the agent still produces a closing status
    message on stdout in that case, it just never arrives as a tool call. This
    persists that message as the executive summary (clearly marked as
    unconfirmed) instead of leaving ``report.md`` without one, retrying the
    write a few times in case the failure is a transient disk error rather
    than a lost call.

    Deliberately uses ``report.write()``, not ``report.finish()`` — this must
    never flip ``finish_scan_called``, which stays reserved for a real,
    acknowledged call so run history keeps an honest record of what the agent
    itself confirmed.
    """
    if history_record is not None and history_record.finish_scan_called:
        return False
    if not tail_text.strip():
        return False

    content = (
        "**UNCONFIRMED — salvaged after the assessment ended without a "
        "successful `finish_scan` call reaching the report backend.** The "
        "following is the agent's own last reported status, not a verified "
        "final summary; treat any findings in this report as partial.\n\n"
        + tail_text.strip()
    )

    for attempt in range(retries):
        try:
            report.write({"content": content, "section": "executive_summary"})
        except OSError:
            if attempt == retries - 1:
                logger.exception("Salvage report write failed after %d attempt(s)", retries)
                return False
            time.sleep(backoff_seconds * (2**attempt))
        else:
            return True
    return False
