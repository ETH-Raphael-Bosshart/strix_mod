"""Tests for strix.reporting.before_after (Group 7)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from strix.reporting.before_after import (
    compare_reports,
    generate_delta_report,
    load_report,
    render_delta_markdown,
)


if TYPE_CHECKING:
    from pathlib import Path


def _finding(title: str, severity: str = "High", target: str = "https://x") -> dict[str, Any]:
    return {"title": title, "severity": severity, "target": target, "endpoint": ""}


def _report(findings: list[dict[str, Any]], target: str = "https://x") -> dict[str, Any]:
    return {"findings": findings, "target": target}


# --- compare_reports -----------------------------------------------------------


def test_compare_reports_detects_new() -> None:
    delta = compare_reports(_report([]), _report([_finding("SQLi")]))
    assert [f["title"] for f in delta.new] == ["SQLi"]
    assert delta.fixed == []


def test_compare_reports_detects_fixed() -> None:
    delta = compare_reports(_report([_finding("SQLi")]), _report([]))
    assert [f["title"] for f in delta.fixed] == ["SQLi"]
    assert delta.new == []


def test_compare_reports_detects_worsened_severity() -> None:
    delta = compare_reports(
        _report([_finding("SQLi", severity="Medium")]),
        _report([_finding("SQLi", severity="Critical")]),
    )
    assert len(delta.worsened) == 1
    assert delta.worsened[0].from_severity == "Medium"
    assert delta.worsened[0].to_severity == "Critical"


def test_compare_reports_detects_improved_severity() -> None:
    delta = compare_reports(
        _report([_finding("SQLi", severity="Critical")]),
        _report([_finding("SQLi", severity="Low")]),
    )
    assert len(delta.improved) == 1
    assert delta.improved[0].from_severity == "Critical"
    assert delta.improved[0].to_severity == "Low"


def test_compare_reports_unchanged_severity_stays_unchanged() -> None:
    delta = compare_reports(
        _report([_finding("SQLi", severity="High")]),
        _report([_finding("SQLi", severity="High")]),
    )
    assert len(delta.unchanged) == 1
    assert delta.worsened == []
    assert delta.improved == []


def test_compare_reports_captures_target_names() -> None:
    delta = compare_reports(_report([], target="a.com"), _report([], target="b.com"))
    assert delta.baseline_target == "a.com"
    assert delta.current_target == "b.com"


def test_has_changes_false_for_identical_reports() -> None:
    delta = compare_reports(_report([_finding("SQLi")]), _report([_finding("SQLi")]))
    assert delta.has_changes() is False


def test_has_changes_true_when_new_finding_present() -> None:
    delta = compare_reports(_report([]), _report([_finding("SQLi")]))
    assert delta.has_changes() is True


# --- render_delta_markdown -------------------------------------------------------


def test_render_delta_markdown_no_changes() -> None:
    delta = compare_reports(_report([_finding("SQLi")]), _report([_finding("SQLi")]))
    markdown = render_delta_markdown(delta)
    assert "No changes detected" in markdown


def test_render_delta_markdown_includes_all_sections() -> None:
    baseline = _report([_finding("Fixed Bug"), _finding("Worse Bug", severity="Low")])
    current = _report(
        [_finding("Worse Bug", severity="Critical"), _finding("New Bug")]
    )
    delta = compare_reports(baseline, current)
    markdown = render_delta_markdown(delta)
    assert "## New" in markdown
    assert "New Bug" in markdown
    assert "## Fixed" in markdown
    assert "Fixed Bug" in markdown
    assert "## Worsened" in markdown
    assert "Low -> Critical" in markdown


# --- load_report / generate_delta_report -----------------------------------------


def test_load_report_reads_json(tmp_path: Path) -> None:
    path = tmp_path / "r.json"
    path.write_text(json.dumps(_report([_finding("SQLi")])))
    assert load_report(path)["findings"][0]["title"] == "SQLi"


def test_generate_delta_report_writes_markdown_file(tmp_path: Path) -> None:
    baseline_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    output_path = tmp_path / "delta.md"
    baseline_path.write_text(json.dumps(_report([])))
    current_path.write_text(json.dumps(_report([_finding("SQLi")])))

    delta = generate_delta_report(baseline_path, current_path, output_path)

    assert len(delta.new) == 1
    assert output_path.exists()
    assert "SQLi" in output_path.read_text()


def test_generate_delta_report_without_output_path_skips_write(tmp_path: Path) -> None:
    baseline_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    baseline_path.write_text(json.dumps(_report([])))
    current_path.write_text(json.dumps(_report([_finding("SQLi")])))

    delta = generate_delta_report(baseline_path, current_path)
    assert len(delta.new) == 1
