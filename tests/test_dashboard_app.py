"""Tests for strix.dashboard.app (Group 6)."""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING, Any

import pytest

from strix.dashboard.app import (
    agent_status_rows,
    build_timeline_data,
    compliance_summary,
    filter_and_sort_findings,
    grouped_plugin_names,
    load_report_data,
    render_agents_page,
    render_findings_page,
    render_live_terminal_page,
    render_new_scan_page,
    render_overview_page,
    render_plugin_picker,
    render_status_banner,
    render_timeline_page,
    resolve_run_dir,
    risk_gauge_value,
    severity_counts,
)
from strix.dashboard.scan_launcher import LaunchResult, ScanStatus


if TYPE_CHECKING:
    from pathlib import Path


def _finding(**overrides: Any) -> dict[str, Any]:
    base = {
        "id": "f1", "title": "SQL Injection", "severity": "High", "category": "injection",
        "discovered_by": "web", "cvss": {"score": 7.5}, "description": "desc", "target": "x",
    }
    base.update(overrides)
    return base


# --- resolve_run_dir / load_report_data ------------------------------------


def test_resolve_run_dir_uses_env_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STRIX_DASHBOARD_RUN_DIR", str(tmp_path / "myrun"))
    assert resolve_run_dir() == tmp_path / "myrun"


def test_resolve_run_dir_raises_when_nothing_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("STRIX_DASHBOARD_RUN_DIR", raising=False)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(FileNotFoundError, match="No strix_runs"):
        resolve_run_dir()


def test_load_report_data_prefers_full_report(tmp_path: Path) -> None:
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    (reports_dir / "report.json").write_text(json.dumps({"source": "full"}))
    (reports_dir / "report_live.json").write_text(json.dumps({"source": "live"}))
    assert load_report_data(tmp_path)["source"] == "full"


def test_load_report_data_falls_back_to_live_summary(tmp_path: Path) -> None:
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    (reports_dir / "report_live.json").write_text(json.dumps({"source": "live"}))
    assert load_report_data(tmp_path)["source"] == "live"


def test_load_report_data_empty_when_nothing_exists(tmp_path: Path) -> None:
    assert load_report_data(tmp_path) == {}


def test_load_report_data_handles_corrupt_json(tmp_path: Path) -> None:
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    (reports_dir / "report.json").write_text("not json{{{")
    assert load_report_data(tmp_path) == {}


# --- pure computation functions ---------------------------------------------


def test_risk_gauge_value_reads_risk_score() -> None:
    assert risk_gauge_value({"risk_score": 72.5}) == 72.5


def test_risk_gauge_value_defaults_to_zero() -> None:
    assert risk_gauge_value({}) == 0.0


def test_severity_counts_tallies_findings() -> None:
    report = {
        "findings": [
            _finding(severity="Critical"), _finding(severity="Critical"), _finding(severity="Low"),
        ]
    }
    counts = severity_counts(report)
    assert counts["Critical"] == 2
    assert counts["Low"] == 1
    assert counts["High"] == 0


def test_filter_and_sort_findings_by_severity() -> None:
    findings = [_finding(severity="Critical"), _finding(severity="Low")]
    result = filter_and_sort_findings(findings, severity="Critical")
    assert len(result) == 1
    assert result[0]["severity"] == "Critical"


def test_filter_and_sort_findings_by_category_and_agent() -> None:
    findings = [
        _finding(category="xss", discovered_by="web"),
        _finding(category="injection", discovered_by="cloud"),
    ]
    result = filter_and_sort_findings(findings, category="xss")
    assert len(result) == 1
    result2 = filter_and_sort_findings(findings, agent="cloud")
    assert len(result2) == 1


def test_filter_and_sort_findings_sorts_by_cvss_descending() -> None:
    findings = [
        _finding(title="low", cvss={"score": 2.0}),
        _finding(title="high", cvss={"score": 9.0}),
    ]
    result = filter_and_sort_findings(findings, sort_by="cvss_score")
    assert [f["title"] for f in result] == ["high", "low"]


def test_filter_and_sort_findings_all_is_noop() -> None:
    findings = [_finding(), _finding()]
    assert len(filter_and_sort_findings(findings, severity="All")) == 2


def test_build_timeline_data_maps_phases() -> None:
    report = {
        "phases": [
            {"name": "Recon", "status": "Completed", "started_at": "t0", "completed_at": "t1"},
        ]
    }
    rows = build_timeline_data(report)
    assert rows == [{"phase": "Recon", "status": "Completed", "start": "t0", "end": "t1"}]


def test_build_timeline_data_empty_without_phases() -> None:
    assert build_timeline_data({}) == []


def test_compliance_summary_returns_scores() -> None:
    report = {"compliance_score": {"SOC2": 80.0, "ISO27001": 90.0}}
    assert compliance_summary(report) == {"SOC2": 80.0, "ISO27001": 90.0}


def test_agent_status_rows_empty_without_file(tmp_path: Path) -> None:
    assert agent_status_rows(tmp_path) == []


def test_agent_status_rows_reads_coordinator_status(tmp_path: Path) -> None:
    (tmp_path / "coordinator_status.json").write_text(
        json.dumps({"agents": [{"agent": "web", "status": "running"}]})
    )
    rows = agent_status_rows(tmp_path)
    assert rows == [{"agent": "web", "status": "running"}]


def test_agent_status_rows_handles_corrupt_file(tmp_path: Path) -> None:
    (tmp_path / "coordinator_status.json").write_text("not json")
    assert agent_status_rows(tmp_path) == []


# --- render_* functions (fake streamlit double) ------------------------------


class _FakeColumn:
    def __init__(self, recorder: list[tuple[str, tuple[Any, ...]]]) -> None:
        self._recorder = recorder

    def metric(self, *args: Any) -> None:
        self._recorder.append(("metric", args))

    def download_button(self, *args: Any, **kwargs: Any) -> None:
        self._recorder.append(("download_button", args))


class _FakeExpander:
    def __init__(self, recorder: list[tuple[str, tuple[Any, ...]]], title: str) -> None:
        self._recorder = recorder
        recorder.append(("expander", (title,)))

    def __enter__(self) -> _FakeExpander:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class FakeStreamlit:
    """Records every call instead of rendering — enough to assert render_*
    functions call the right widgets with the right content, without a
    real Streamlit script context."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[Any, ...]]] = []
        self._select_responses: dict[str, Any] = {}

    def header(self, *a: Any) -> None:
        self.calls.append(("header", a))

    def subheader(self, *a: Any) -> None:
        self.calls.append(("subheader", a))

    def write(self, *a: Any) -> None:
        self.calls.append(("write", a))

    def caption(self, *a: Any) -> None:
        self.calls.append(("caption", a))

    def info(self, *a: Any) -> None:
        self.calls.append(("info", a))

    def progress(self, *a: Any, **k: Any) -> None:
        self.calls.append(("progress", (*a, k) if k else a))

    def columns(self, n: int) -> tuple[_FakeColumn, ...]:
        return tuple(_FakeColumn(self.calls) for _ in range(n))

    def selectbox(self, label: str, options: Any = (), **_k: Any) -> Any:
        self.calls.append(("selectbox", (label,)))
        return self._select_responses.get(label, next(iter(options), None))

    def radio(self, label: str, options: Any = (), **_k: Any) -> Any:
        self.calls.append(("radio", (label,)))
        return self._select_responses.get(label, next(iter(options), None))

    def multiselect(self, label: str, options: Any = (), **_k: Any) -> list[Any]:
        self.calls.append(("multiselect", (label,)))
        return list(self._select_responses.get(label, []))

    def expander(self, title: str) -> _FakeExpander:
        return _FakeExpander(self.calls, title)

    def text_input(self, label: str, **_k: Any) -> str:
        self.calls.append(("text_input", (label,)))
        return self._select_responses.get(label, "")

    def button(self, *a: Any, **_k: Any) -> bool:
        self.calls.append(("button", a))
        return bool(self._select_responses.get(a[0] if a else "button", False))

    def code(self, *a: Any, **_k: Any) -> None:
        self.calls.append(("code", a))

    def success(self, *a: Any) -> None:
        self.calls.append(("success", a))

    def error(self, *a: Any) -> None:
        self.calls.append(("error", a))

    def download_button(self, *a: Any, **k: Any) -> None:
        self.calls.append(("download_button", a))

    def rerun(self) -> None:
        self.calls.append(("rerun", ()))

    def markdown(self, *a: Any, **k: Any) -> None:
        self.calls.append(("markdown", a))


def test_render_overview_page_shows_counts_and_risk(tmp_path: Path) -> None:
    st = FakeStreamlit()
    report = {
        "findings": [_finding(severity="Critical")],
        "risk_score": 55.0,
        "overall_risk_rating": "High",
    }
    render_overview_page(st, report, tmp_path)
    metric_calls = [c for c in st.calls if c[0] == "metric"]
    assert any(c[1] == ("Critical", 1) for c in metric_calls)
    assert any("55.0" in str(v) for c in metric_calls for v in c[1])


def test_render_overview_page_shows_compliance_when_present(tmp_path: Path) -> None:
    st = FakeStreamlit()
    report = {"findings": [], "compliance_score": {"SOC2": 80.0}}
    render_overview_page(st, report, tmp_path)
    assert any(c[0] == "progress" for c in st.calls)


def test_render_run_status_banner_flags_failed_run(tmp_path: Path) -> None:
    from strix.dashboard.app import render_run_status_banner
    from strix.report.writer import write_run_record

    write_run_record(tmp_path, {"status": "failed", "error": "OAuth session expired"})
    st = FakeStreamlit()
    render_run_status_banner(st, tmp_path)
    assert any(c[0] == "error" and "OAuth session expired" in c[1][0] for c in st.calls)


def test_render_run_status_banner_silent_when_completed(tmp_path: Path) -> None:
    from strix.dashboard.app import render_run_status_banner
    from strix.report.writer import write_run_record

    write_run_record(tmp_path, {"status": "completed"})
    st = FakeStreamlit()
    render_run_status_banner(st, tmp_path)
    assert not any(c[0] in ("error", "info") for c in st.calls)


def test_render_run_progress_panel_noop_without_matching_record(tmp_path: Path) -> None:
    from strix.dashboard.app import render_run_progress_panel

    st = FakeStreamlit()
    render_run_progress_panel(st, tmp_path)
    assert st.calls == []


def test_render_run_progress_panel_shows_progress_for_matching_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from strix.backends.claude_code.run_history import RunProgress, RunRecord
    from strix.dashboard.app import render_run_progress_panel

    record = RunRecord(
        run_id="abc12345",
        timestamp="2026-08-08T12:00:00+00:00",
        target="example.com",
        status="interrupted",
        exit_reason="Session limit reached",
        progress=RunProgress(
            phases_completed=["recon", "tls"],
            phases_remaining=["web", "exploit"],
            last_action="nuclei -u https://example.com",
            percent_complete=50,
        ),
    )
    monkeypatch.setattr("strix.dashboard.app.run_history.find_by_run_dir", lambda _d: record)

    st = FakeStreamlit()
    render_run_progress_panel(st, tmp_path)

    assert any(c[0] == "progress" for c in st.calls)
    assert any("50%" in str(c[1]) for c in st.calls if c[0] == "progress")
    assert any("nuclei" in str(c[1]) for c in st.calls if c[0] == "markdown")
    assert any(c[0] == "caption" and "Session limit reached" in str(c[1]) for c in st.calls)


def test_render_run_progress_panel_noop_when_backend_extra_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from strix.dashboard.app import render_run_progress_panel

    monkeypatch.setattr("strix.dashboard.app.run_history", None)
    st = FakeStreamlit()
    render_run_progress_panel(st, tmp_path)
    assert st.calls == []


def test_render_report_downloads_offers_existing_files(tmp_path: Path) -> None:
    from strix.dashboard.app import render_report_downloads

    (tmp_path / "reports").mkdir()
    (tmp_path / "reports" / "report.json").write_text("{}")
    (tmp_path / "reports" / "report.pdf").write_bytes(b"%PDF-1.4")
    st = FakeStreamlit()
    render_report_downloads(st, tmp_path)
    labels = [c[1][0] for c in st.calls if c[0] == "download_button"]
    assert labels == ["JSON report", "PDF report"]


def test_render_report_downloads_noop_when_nothing_generated(tmp_path: Path) -> None:
    from strix.dashboard.app import render_report_downloads

    st = FakeStreamlit()
    render_report_downloads(st, tmp_path)
    assert not any(c[0] == "download_button" for c in st.calls)


def test_render_findings_page_empty_shows_info() -> None:
    st = FakeStreamlit()
    render_findings_page(st, {"findings": []})
    assert ("info", ("No findings recorded yet.",)) in st.calls


def test_render_findings_page_renders_expander_per_finding() -> None:
    st = FakeStreamlit()
    st._select_responses = {
        "Severity": "All", "Category": "All", "Agent": "All", "Sort by": "cvss_score",
    }
    report = {"findings": [_finding(title="XSS bug")]}
    render_findings_page(st, report)
    expander_titles = [c[1][0] for c in st.calls if c[0] == "expander"]
    assert any("XSS bug" in t for t in expander_titles)


def test_render_agents_page_empty_shows_info(tmp_path: Path) -> None:
    st = FakeStreamlit()
    render_agents_page(st, tmp_path)
    assert any(c[0] == "info" for c in st.calls)


def test_render_agents_page_shows_agent_rows(tmp_path: Path) -> None:
    (tmp_path / "coordinator_status.json").write_text(
        json.dumps({"agents": [{"agent": "web", "status": "running", "detail": "scanning"}]})
    )
    st = FakeStreamlit()
    render_agents_page(st, tmp_path)
    assert any("web" in str(c[1]) for c in st.calls if c[0] == "write")


def test_render_timeline_page_empty_shows_info() -> None:
    st = FakeStreamlit()
    render_timeline_page(st, {})
    assert any(c[0] == "info" for c in st.calls)


def test_render_timeline_page_shows_phase_rows() -> None:
    st = FakeStreamlit()
    report = {"phases": [{"name": "Recon", "status": "Completed"}]}
    render_timeline_page(st, report)
    assert any("Recon" in str(c[1]) for c in st.calls if c[0] == "write")


# --- render_status_banner / render_new_scan_page / render_live_terminal_page -


def test_render_status_banner_shows_caption_when_no_active_scans(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("strix.dashboard.app.list_active_scans", list)
    st = FakeStreamlit()
    render_status_banner(st)
    assert any(c[0] == "caption" for c in st.calls)
    assert not any(c[0] == "info" for c in st.calls)


def test_render_status_banner_shows_running_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "strix.dashboard.app.list_active_scans",
        lambda: [
            ScanStatus(
                run_name="dash-x", target="https://x", engagement="acme",
                scan_mode="quick", started_at=0.0, pid=1, running=True,
            )
        ],
    )
    st = FakeStreamlit()
    render_status_banner(st)
    info_calls = [c for c in st.calls if c[0] == "info"]
    assert len(info_calls) == 1
    assert "https://x" in str(info_calls[0])
    assert "acme" in str(info_calls[0])


def test_render_new_scan_page_no_target_disables_button(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("strix.dashboard.app.load_engagements", list)
    st = FakeStreamlit()
    result = render_new_scan_page(st)
    assert result is None
    button_calls = [c for c in st.calls if c[0] == "button"]
    assert button_calls  # a "Start Scan" button was rendered


def test_render_new_scan_page_launches_and_returns_run_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("strix.dashboard.app.load_engagements", list)
    monkeypatch.setattr(
        "strix.dashboard.app.launch_scan",
        lambda **_kwargs: LaunchResult(run_name="dash-abc", pid=123, log_path=None),  # type: ignore[arg-type]
    )
    st = FakeStreamlit()
    st._select_responses = {
        "Target (URL, domain, or IP)": "https://example.com", "Start Scan": True,
    }

    result = render_new_scan_page(st)

    assert result == "dash-abc"
    assert any(c[0] == "success" for c in st.calls)


def test_render_new_scan_page_shows_error_on_launch_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _fail(**_kwargs: Any) -> Any:
        raise ValueError("run 'dash-abc' already exists")

    monkeypatch.setattr("strix.dashboard.app.load_engagements", list)
    monkeypatch.setattr("strix.dashboard.app.launch_scan", _fail)
    st = FakeStreamlit()
    st._select_responses = {
        "Target (URL, domain, or IP)": "https://example.com", "Start Scan": True,
    }

    result = render_new_scan_page(st)

    assert result is None
    assert any(c[0] == "error" for c in st.calls)


def test_render_live_terminal_page_no_runs_shows_info(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("strix.dashboard.app.list_active_scans", list)
    st = FakeStreamlit()
    render_live_terminal_page(st, preselect_run=None)
    assert any(c[0] == "info" for c in st.calls)


def test_render_live_terminal_page_shows_log_and_status(monkeypatch: pytest.MonkeyPatch) -> None:
    status = ScanStatus(
        run_name="dash-x", target="https://x", engagement="", scan_mode="quick",
        started_at=time.time(), pid=42, running=False,
    )
    monkeypatch.setattr("strix.dashboard.app.list_active_scans", list)
    monkeypatch.setattr("strix.dashboard.app.get_status", lambda _run: status)
    monkeypatch.setattr("strix.dashboard.app.tail_log", lambda _run, **_k: "scan output here")

    st = FakeStreamlit()
    render_live_terminal_page(st, preselect_run="dash-x")

    code_calls = [c for c in st.calls if c[0] == "code"]
    assert any("scan output here" in str(c) for c in code_calls)
    metric_calls = [c for c in st.calls if c[0] == "metric"]
    assert any(c[1] == ("Status", "Finished") for c in metric_calls)


def test_render_live_terminal_page_shows_selected_plugins(monkeypatch: pytest.MonkeyPatch) -> None:
    status = ScanStatus(
        run_name="dash-x", target="https://x", engagement="", scan_mode="quick",
        started_at=time.time(), pid=42, running=False, plugins=["prompt_injection", "evolution"],
    )
    monkeypatch.setattr("strix.dashboard.app.list_active_scans", list)
    monkeypatch.setattr("strix.dashboard.app.get_status", lambda _run: status)
    monkeypatch.setattr("strix.dashboard.app.tail_log", lambda _run, **_k: "")

    st = FakeStreamlit()
    render_live_terminal_page(st, preselect_run="dash-x")

    assert any("prompt_injection" in str(c) for c in st.calls if c[0] == "caption")


# --- grouped_plugin_names / render_plugin_picker -----------------------------


def test_grouped_plugin_names_covers_all_categories() -> None:
    groups = grouped_plugin_names()
    # Exercises the real PluginRegistry — all 7 categories from this session's
    # build should be present and non-empty.
    assert set(groups.keys()) == {
        "recon", "web", "cloud", "exploit", "ad", "traffic", "ai_redteam",
    }
    assert "prompt_injection" in groups["ai_redteam"]
    assert "evolution" in groups["web"]


def test_grouped_plugin_names_sorted_within_category() -> None:
    groups = grouped_plugin_names()
    for names in groups.values():
        assert names == sorted(names)


def test_render_plugin_picker_default_mode_returns_none_none() -> None:
    st = FakeStreamlit()  # no _select_responses -> radio defaults to first option (None mode)
    plugins, categories = render_plugin_picker(st)
    assert plugins is None
    assert categories is None


def test_render_plugin_picker_category_mode_returns_categories() -> None:
    st = FakeStreamlit()
    st._select_responses = {
        "Plugins": "By category",
        "Categories": ["ai_redteam"],
    }
    plugins, categories = render_plugin_picker(st)
    assert plugins is None
    assert categories == ["ai_redteam"]


def test_render_plugin_picker_individual_mode_returns_plugin_names() -> None:
    st = FakeStreamlit()
    st._select_responses = {
        "Plugins": "Pick individually",
        "Select plugins": ["ai_redteam: prompt_injection", "web: evolution"],
    }
    plugins, categories = render_plugin_picker(st)
    assert plugins == ["prompt_injection", "evolution"]
    assert categories is None
