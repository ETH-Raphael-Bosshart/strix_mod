"""Trend analysis: compares the current scan against a history of previous
scans (each a ``PentestReport.to_dict()``-shaped JSON, e.g. from
``--report-format json`` runs saved over time) to surface what's new,
fixed, or regressed, plus a risk-score-over-time series.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)


def finding_key(finding: dict[str, Any]) -> str:
    """Stable identity for a finding across scans.

    ``finding["id"]`` is a fresh random uuid every scan (see
    ``strix.reporting.models.Finding``), so it can't be used to recognize
    "the same finding" across runs — title+target+endpoint is what's
    actually stable for a recurring vulnerability.
    """
    return "|".join(
        [finding.get("title", ""), finding.get("target", ""), finding.get("endpoint", "")]
    )


@dataclass
class TrendDelta:
    new_findings: list[dict[str, Any]] = field(default_factory=list)
    fixed_findings: list[dict[str, Any]] = field(default_factory=list)
    recurring_findings: list[dict[str, Any]] = field(default_factory=list)
    # Findings that are "new" relative to the immediately preceding scan but
    # existed (and were presumably fixed) in an even earlier scan.
    reappeared_findings: list[dict[str, Any]] = field(default_factory=list)


def compare_scans(previous: dict[str, Any], current: dict[str, Any]) -> TrendDelta:
    """Two-scan diff: everything in ``current`` not in ``previous`` is new,
    everything in ``previous`` not in ``current`` is fixed."""
    prev_findings = {finding_key(f): f for f in previous.get("findings", [])}
    curr_findings = {finding_key(f): f for f in current.get("findings", [])}

    new = [f for key, f in curr_findings.items() if key not in prev_findings]
    fixed = [f for key, f in prev_findings.items() if key not in curr_findings]
    recurring = [f for key, f in curr_findings.items() if key in prev_findings]

    return TrendDelta(new_findings=new, fixed_findings=fixed, recurring_findings=recurring)


class TrendAnalyzer:
    """Holds a scan-history timeline (oldest first) and computes trend data
    relative to the most recent scan."""

    def __init__(self, history: list[dict[str, Any]]) -> None:
        self._history = history

    @classmethod
    def from_history_dir(cls, history_dir: Path) -> TrendAnalyzer:
        """Load every ``*.json`` report in a directory, sorted by
        ``generated_at`` (falls back to filename order for reports missing
        that field). Unreadable files are skipped, not fatal."""
        reports = []
        for path in sorted(history_dir.glob("*.json")):
            try:
                reports.append(json.loads(path.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError):
                logger.debug("Skipping unreadable scan history file %s", path, exc_info=True)
        reports.sort(key=lambda r: r.get("generated_at", ""))
        return cls(reports)

    def delta(self) -> TrendDelta:
        if not self._history:
            return TrendDelta()
        if len(self._history) == 1:
            # Nothing to compare against — every finding in the sole scan
            # is "new" relative to an empty baseline.
            return TrendDelta(new_findings=list(self._history[-1].get("findings", [])))

        previous, current = self._history[-2], self._history[-1]
        delta = compare_scans(previous, current)
        delta.reappeared_findings = self._find_reappeared(delta.new_findings)
        return delta

    def _find_reappeared(self, new_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Of this scan's new findings, which existed in some scan before
        the immediately preceding one (i.e. were fixed at some point and
        have now come back)?"""
        if len(self._history) < 3:
            return []
        earlier_keys: set[str] = set()
        for report in self._history[:-2]:
            earlier_keys.update(finding_key(f) for f in report.get("findings", []))
        return [f for f in new_findings if finding_key(f) in earlier_keys]

    def risk_score_trend(self) -> list[tuple[str, float]]:
        """(generated_at, risk_score) pairs across the whole history, in order."""
        trend = []
        for report in self._history:
            try:
                score = float(report.get("risk_score", 0.0))
            except (TypeError, ValueError):
                score = 0.0
            trend.append((report.get("generated_at", ""), score))
        return trend

    def summary(self) -> dict[str, Any]:
        delta = self.delta()
        return {
            "scans_analyzed": len(self._history),
            "new_count": len(delta.new_findings),
            "fixed_count": len(delta.fixed_findings),
            "recurring_count": len(delta.recurring_findings),
            "reappeared_count": len(delta.reappeared_findings),
            "risk_score_trend": self.risk_score_trend(),
        }
