"""Tests for strix.reporting.executive_briefing (Group 7)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from strix.reporting.executive_briefing import generate_executive_briefing, save_executive_briefing


if TYPE_CHECKING:
    from pathlib import Path


def _finding(title: str, severity: str = "High", score: float = 7.5) -> dict[str, Any]:
    return {"title": title, "severity": severity, "cvss": {"score": score}}


def _report(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "target": "https://example.com",
        "findings": [_finding("SQL Injection", "Critical", 9.8)],
        "total_findings": 1,
        "critical_count": 1,
        "high_count": 0,
        "overall_risk_rating": "Critical",
        "compliance_score": {"SOC2": 72.0},
        "methodology": "Black-box + white-box testing.",
        "standards": ["OWASP ASVS"],
    }
    base.update(overrides)
    return base


def test_generates_exactly_five_slides() -> None:
    html = generate_executive_briefing(_report())
    assert html.count('<section class="slide">') == 5


def test_slide_titles_match_spec() -> None:
    html = generate_executive_briefing(_report())
    for title in (
        "Executive Summary", "Top 5 Risks", "Compliance Status",
        "Remediation Roadmap", "Methodology",
    ):
        assert title in html


def test_is_self_contained_no_external_resources() -> None:
    html = generate_executive_briefing(_report())
    assert "http://" not in html
    assert "https://cdn" not in html
    assert "<script src=" not in html
    assert "<link " not in html


def test_executive_summary_includes_target_and_counts() -> None:
    html = generate_executive_briefing(_report())
    assert "example.com" in html
    assert "Critical" in html


def test_top_risks_lists_findings_sorted_by_severity() -> None:
    report = _report(
        findings=[_finding("Low Bug", "Low", 2.0), _finding("Critical Bug", "Critical", 9.9)]
    )
    html = generate_executive_briefing(report)
    critical_pos = html.index("Critical Bug")
    low_pos = html.index("Low Bug")
    assert critical_pos < low_pos


def test_top_risks_limited_to_five() -> None:
    findings = [_finding(f"Bug {i}", "High", 7.0) for i in range(10)]
    html = generate_executive_briefing(_report(findings=findings))
    assert html.count("Bug ") == 5


def test_no_findings_shows_placeholder() -> None:
    html = generate_executive_briefing(_report(findings=[]))
    assert "No findings recorded" in html


def test_compliance_slide_shows_scores() -> None:
    html = generate_executive_briefing(_report())
    assert "SOC2" in html
    assert "72%" in html


def test_no_compliance_shows_placeholder() -> None:
    html = generate_executive_briefing(_report(compliance_score={}))
    assert "No compliance scoring available" in html


def test_roadmap_reflects_actual_severity_mix() -> None:
    report = _report(findings=[_finding("Crit Bug", "Critical"), _finding("Med Bug", "Medium")])
    html = generate_executive_briefing(report)
    assert "Immediate (0-7 days)" in html
    assert "Short-term (30 days)" in html


def test_methodology_and_standards_rendered() -> None:
    html = generate_executive_briefing(_report())
    assert "Black-box + white-box testing." in html
    assert "OWASP ASVS" in html


# --- XSS-safety: this is the whole reason for html.escape() throughout ------


def test_finding_title_with_script_tag_is_escaped() -> None:
    report = _report(findings=[_finding("<script>alert(1)</script>", "Critical", 9.0)])
    html = generate_executive_briefing(report)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_target_with_html_is_escaped() -> None:
    html = generate_executive_briefing(_report(target="<img src=x onerror=alert(1)>"))
    assert "<img src=x onerror=alert(1)>" not in html
    assert "&lt;img" in html


def test_methodology_with_html_is_escaped() -> None:
    html = generate_executive_briefing(_report(methodology="<b>bold</b> methodology"))
    assert "<b>bold</b>" not in html
    assert "&lt;b&gt;bold&lt;/b&gt;" in html


# --- save_executive_briefing --------------------------------------------------


def test_save_executive_briefing_writes_file(tmp_path: Path) -> None:
    output_path = tmp_path / "briefing.html"
    result = save_executive_briefing(_report(), output_path)
    assert result == output_path
    assert output_path.exists()
    assert "Executive Summary" in output_path.read_text(encoding="utf-8")
