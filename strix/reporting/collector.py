"""Collects findings and phase progress in real time during a scan.

A per-scan instance (constructed once per ``run_claude_code_scan`` call and
composed into ``ReportManager``) rather than a process-wide singleton: a
global singleton would leak state across concurrent scans (e.g. in tests) and
doesn't match how every other piece of scan state in this codebase
(``ReportManager``, ``session_manager``'s session cache) is scoped per
``run_name`` instead.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from strix.reporting.models import PentestReport, RawToolCall, ScanPhase


if TYPE_CHECKING:
    from pathlib import Path

    from strix.reporting.models import Finding

logger = logging.getLogger(__name__)

_MAX_RAW_OUTPUT_CHARS = 4000
_MAX_RAW_OUTPUT_ENTRIES = 200


class ReportCollector:
    """Collects findings and phase progress during a single scan."""

    def __init__(
        self, report_dir: Path, target: str = "", in_scope: list[str] | None = None
    ) -> None:
        self.report = PentestReport(target=target, in_scope=in_scope or [])
        self.report.start_date = datetime.now(UTC)
        self._report_dir = report_dir
        self._report_dir.mkdir(parents=True, exist_ok=True)

    def start_phase(self, name: str, plugins: list[str] | None = None) -> None:
        self.report.phases.append(
            ScanPhase(
                name=name,
                status="Running",
                started_at=datetime.now(UTC),
                plugins_used=plugins or [],
            )
        )
        self._autosave()

    def complete_phase(self, name: str) -> None:
        for phase in self.report.phases:
            if phase.name == name and phase.status != "Completed":
                phase.status = "Completed"
                phase.completed_at = datetime.now(UTC)
                break
        self._autosave()

    def add_finding(self, finding: Finding) -> None:
        self.report.add_finding(finding)
        self._autosave()

    def set_scan_config(self, config: dict[str, Any]) -> None:
        self.report.scan_config = config
        self._autosave()

    def add_raw_output(self, tool: str, summary: str, output: str) -> None:
        """Record one tool call's output for the report's appendix.

        Bounded on both axes (entry count + per-entry length) — this backs a
        human-read appendix, not a full replay log, and an unbounded scan
        (hundreds of terminal_execute calls) would otherwise bloat every
        export format indefinitely.
        """
        if len(self.report.raw_tool_output) >= _MAX_RAW_OUTPUT_ENTRIES:
            return
        truncated = output
        if len(truncated) > _MAX_RAW_OUTPUT_CHARS:
            truncated = truncated[:_MAX_RAW_OUTPUT_CHARS] + "\n… (truncated)"
        self.report.raw_tool_output.append(
            RawToolCall(tool=tool, summary=summary, output=truncated)
        )
        self._autosave()

    def finalize(self) -> PentestReport:
        """Call once the scan is complete. Returns the finished report."""
        self.report.end_date = datetime.now(UTC)
        for phase in self.report.phases:
            if phase.status == "Running":
                phase.status = "Completed"
                phase.completed_at = datetime.now(UTC)
        self._autosave()
        return self.report

    def _autosave(self) -> None:
        path = self._report_dir / "report_live.json"
        try:
            path.write_text(json.dumps(_live_summary(self.report), indent=2, default=str))
        except OSError:
            logger.exception("Failed to autosave live report summary")


def _live_summary(report: PentestReport) -> dict[str, Any]:
    return {
        "id": report.id,
        "target": report.target,
        "findings_count": report.total_findings,
        "risk_rating": report.overall_risk_rating,
        "risk_score": report.risk_score,
        "phases": [{"name": p.name, "status": p.status} for p in report.phases],
        "findings": [f.to_summary_dict() for f in report.findings],
    }
