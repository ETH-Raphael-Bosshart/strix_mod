"""CVSS 3.1 scoring via the real ``cvss`` package.

The agent-graph backend's ``create_vulnerability_report`` tool
(``strix/tools/reporting/tool.py``) already scores this way; this module
exists so the Claude Code backend's reporting pipeline uses the same
canonical implementation instead of a second hand-rolled formula.
"""

from __future__ import annotations

from typing import Any

from cvss import CVSS3

from strix.reporting.models import CVSSScore, Severity


_METRIC_KEYS = (
    "attack_vector",
    "attack_complexity",
    "privileges_required",
    "user_interaction",
    "scope",
    "confidentiality",
    "integrity",
    "availability",
)
_VECTOR_ABBREVIATIONS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def calculate_cvss(breakdown: dict[str, Any]) -> CVSSScore:
    """Score an 8-metric CVSS 3.1 breakdown (keys per ``_METRIC_KEYS``)."""
    metrics = {key: str(breakdown.get(key, "")) for key in _METRIC_KEYS}
    vector = "CVSS:3.1/" + "/".join(
        f"{abbr}:{metrics[key]}"
        for abbr, key in zip(_VECTOR_ABBREVIATIONS, _METRIC_KEYS, strict=True)
    )
    cvss3 = CVSS3(vector)
    score = float(cvss3.scores()[0])
    severity = Severity.from_cvss_severity(cvss3.severities()[0])

    return CVSSScore(
        score=score,
        vector=vector,
        severity=severity,
        attack_vector=metrics["attack_vector"],
        attack_complexity=metrics["attack_complexity"],
        privileges_required=metrics["privileges_required"],
        user_interaction=metrics["user_interaction"],
        scope=metrics["scope"],
        confidentiality=metrics["confidentiality"],
        integrity=metrics["integrity"],
        availability=metrics["availability"],
    )
