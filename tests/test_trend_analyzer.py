"""Tests for strix.reporting.trend_analyzer (Group 7)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from strix.reporting.trend_analyzer import TrendAnalyzer, compare_scans, finding_key


if TYPE_CHECKING:
    from pathlib import Path


def _finding(title: str, target: str = "https://x", severity: str = "High") -> dict[str, Any]:
    return {"title": title, "target": target, "endpoint": "", "severity": severity}


def _report(
    findings: list[dict[str, Any]], generated_at: str = "t0", risk_score: float = 50.0
) -> dict[str, Any]:
    return {"findings": findings, "generated_at": generated_at, "risk_score": risk_score}


# --- finding_key -----------------------------------------------------------


def test_finding_key_stable_regardless_of_id() -> None:
    a = {"id": "aaa", "title": "SQLi", "target": "x", "endpoint": "/login"}
    b = {"id": "bbb", "title": "SQLi", "target": "x", "endpoint": "/login"}
    assert finding_key(a) == finding_key(b)


def test_finding_key_differs_for_different_findings() -> None:
    a = _finding("SQLi")
    b = _finding("XSS")
    assert finding_key(a) != finding_key(b)


# --- compare_scans -----------------------------------------------------------


def test_compare_scans_detects_new_and_fixed() -> None:
    previous = _report([_finding("SQLi")])
    current = _report([_finding("XSS")])
    delta = compare_scans(previous, current)
    assert [f["title"] for f in delta.new_findings] == ["XSS"]
    assert [f["title"] for f in delta.fixed_findings] == ["SQLi"]


def test_compare_scans_detects_recurring() -> None:
    previous = _report([_finding("SQLi")])
    current = _report([_finding("SQLi")])
    delta = compare_scans(previous, current)
    assert [f["title"] for f in delta.recurring_findings] == ["SQLi"]
    assert delta.new_findings == []
    assert delta.fixed_findings == []


def test_compare_scans_empty_reports() -> None:
    delta = compare_scans(_report([]), _report([]))
    assert delta.new_findings == []
    assert delta.fixed_findings == []
    assert delta.recurring_findings == []


# --- TrendAnalyzer ------------------------------------------------------------


def test_trend_analyzer_single_scan_everything_is_new() -> None:
    analyzer = TrendAnalyzer([_report([_finding("SQLi"), _finding("XSS")])])
    delta = analyzer.delta()
    assert len(delta.new_findings) == 2
    assert delta.fixed_findings == []


def test_trend_analyzer_empty_history() -> None:
    analyzer = TrendAnalyzer([])
    delta = analyzer.delta()
    assert delta.new_findings == []
    assert delta.fixed_findings == []


def test_trend_analyzer_two_scan_delta() -> None:
    history = [_report([_finding("SQLi")]), _report([_finding("XSS")])]
    analyzer = TrendAnalyzer(history)
    delta = analyzer.delta()
    assert [f["title"] for f in delta.new_findings] == ["XSS"]
    assert [f["title"] for f in delta.fixed_findings] == ["SQLi"]


def test_trend_analyzer_detects_reappeared_finding() -> None:
    # Scan 1: SQLi present. Scan 2: SQLi fixed. Scan 3: SQLi back.
    history = [
        _report([_finding("SQLi")], generated_at="t0"),
        _report([_finding("XSS")], generated_at="t1"),
        _report([_finding("SQLi"), _finding("XSS")], generated_at="t2"),
    ]
    analyzer = TrendAnalyzer(history)
    delta = analyzer.delta()
    assert [f["title"] for f in delta.new_findings] == ["SQLi"]
    assert [f["title"] for f in delta.reappeared_findings] == ["SQLi"]


def test_trend_analyzer_no_reappeared_with_fewer_than_three_scans() -> None:
    history = [_report([_finding("SQLi")]), _report([_finding("SQLi"), _finding("XSS")])]
    analyzer = TrendAnalyzer(history)
    delta = analyzer.delta()
    assert delta.reappeared_findings == []


def test_trend_analyzer_genuinely_new_finding_not_marked_reappeared() -> None:
    history = [
        _report([_finding("SQLi")], generated_at="t0"),
        _report([_finding("SQLi")], generated_at="t1"),
        _report([_finding("SQLi"), _finding("CSRF")], generated_at="t2"),
    ]
    analyzer = TrendAnalyzer(history)
    delta = analyzer.delta()
    assert [f["title"] for f in delta.new_findings] == ["CSRF"]
    assert delta.reappeared_findings == []


def test_risk_score_trend_returns_ordered_pairs() -> None:
    history = [
        _report([], generated_at="t0", risk_score=30.0),
        _report([], generated_at="t1", risk_score=45.0),
    ]
    analyzer = TrendAnalyzer(history)
    assert analyzer.risk_score_trend() == [("t0", 30.0), ("t1", 45.0)]


def test_risk_score_trend_handles_missing_score() -> None:
    analyzer = TrendAnalyzer([{"findings": [], "generated_at": "t0"}])
    assert analyzer.risk_score_trend() == [("t0", 0.0)]


def test_summary_reports_all_counts() -> None:
    history = [
        _report([_finding("SQLi")], generated_at="t0"),
        _report([_finding("XSS")], generated_at="t1"),
    ]
    analyzer = TrendAnalyzer(history)
    summary = analyzer.summary()
    assert summary["scans_analyzed"] == 2
    assert summary["new_count"] == 1
    assert summary["fixed_count"] == 1
    assert "risk_score_trend" in summary


def test_from_history_dir_loads_and_sorts_by_generated_at(tmp_path: Path) -> None:
    (tmp_path / "b.json").write_text(
        json.dumps(_report([_finding("XSS")], generated_at="2024-02-01"))
    )
    (tmp_path / "a.json").write_text(
        json.dumps(_report([_finding("SQLi")], generated_at="2024-01-01"))
    )

    analyzer = TrendAnalyzer.from_history_dir(tmp_path)
    delta = analyzer.delta()
    assert [f["title"] for f in delta.new_findings] == ["XSS"]


def test_from_history_dir_skips_corrupt_files(tmp_path: Path) -> None:
    (tmp_path / "good.json").write_text(json.dumps(_report([_finding("SQLi")])))
    (tmp_path / "bad.json").write_text("not json{{{")

    analyzer = TrendAnalyzer.from_history_dir(tmp_path)
    assert len(analyzer.summary()["risk_score_trend"]) == 1


def test_from_history_dir_empty_directory(tmp_path: Path) -> None:
    analyzer = TrendAnalyzer.from_history_dir(tmp_path)
    assert analyzer.summary()["scans_analyzed"] == 0
