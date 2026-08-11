"""Delta report: compares exactly two ``PentestReport.to_dict()``-shaped
scans (this week vs last week, or pre-fix vs post-fix) and reports only
what changed — new findings, fixed findings, and findings whose severity
got worse or better while remaining present.

For trend analysis across a longer scan history (not just two snapshots),
see ``strix.reporting.trend_analyzer``, which this module's key/severity
logic intentionally mirrors.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from strix.reporting.trend_analyzer import finding_key


if TYPE_CHECKING:
    from pathlib import Path

_SEVERITY_RANK = {"Informational": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}


@dataclass
class SeverityChange:
    finding: dict[str, Any]
    from_severity: str
    to_severity: str


@dataclass
class DeltaReport:
    baseline_target: str = ""
    current_target: str = ""
    new: list[dict[str, Any]] = field(default_factory=list)
    fixed: list[dict[str, Any]] = field(default_factory=list)
    worsened: list[SeverityChange] = field(default_factory=list)
    improved: list[SeverityChange] = field(default_factory=list)
    unchanged: list[dict[str, Any]] = field(default_factory=list)

    def has_changes(self) -> bool:
        return bool(self.new or self.fixed or self.worsened or self.improved)


def compare_reports(baseline: dict[str, Any], current: dict[str, Any]) -> DeltaReport:
    baseline_findings = {finding_key(f): f for f in baseline.get("findings", [])}
    current_findings = {finding_key(f): f for f in current.get("findings", [])}

    result = DeltaReport(
        baseline_target=baseline.get("target", ""), current_target=current.get("target", "")
    )

    for key, finding in current_findings.items():
        if key not in baseline_findings:
            result.new.append(finding)
            continue
        before_severity = baseline_findings[key].get("severity", "Informational")
        after_severity = finding.get("severity", "Informational")
        before_rank = _SEVERITY_RANK.get(before_severity, 0)
        after_rank = _SEVERITY_RANK.get(after_severity, 0)
        if after_rank > before_rank:
            result.worsened.append(
                SeverityChange(finding, from_severity=before_severity, to_severity=after_severity)
            )
        elif after_rank < before_rank:
            result.improved.append(
                SeverityChange(finding, from_severity=before_severity, to_severity=after_severity)
            )
        else:
            result.unchanged.append(finding)

    result.fixed = [f for key, f in baseline_findings.items() if key not in current_findings]
    return result


def render_delta_markdown(delta: DeltaReport) -> str:
    lines = [f"# Delta Report: {delta.baseline_target} -> {delta.current_target}", ""]
    if not delta.has_changes():
        lines.append("No changes detected — findings are identical to the baseline.")
        return "\n".join(lines)

    if delta.new:
        lines.append(f"## New ({len(delta.new)})")
        lines.extend(f"- **{f.get('severity')}**: {f.get('title')}" for f in delta.new)
        lines.append("")
    if delta.fixed:
        lines.append(f"## Fixed ({len(delta.fixed)})")
        lines.extend(f"- **{f.get('severity')}**: {f.get('title')}" for f in delta.fixed)
        lines.append("")
    if delta.worsened:
        lines.append(f"## Worsened ({len(delta.worsened)})")
        lines.extend(
            f"- {c.finding.get('title')}: {c.from_severity} -> {c.to_severity}"
            for c in delta.worsened
        )
        lines.append("")
    if delta.improved:
        lines.append(f"## Improved ({len(delta.improved)})")
        lines.extend(
            f"- {c.finding.get('title')}: {c.from_severity} -> {c.to_severity}"
            for c in delta.improved
        )
        lines.append("")
    return "\n".join(lines)


def load_report(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def generate_delta_report(
    baseline_path: Path, current_path: Path, output_path: Path | None = None
) -> DeltaReport:
    delta = compare_reports(load_report(baseline_path), load_report(current_path))
    if output_path is not None:
        output_path.write_text(render_delta_markdown(delta), encoding="utf-8")
    return delta
