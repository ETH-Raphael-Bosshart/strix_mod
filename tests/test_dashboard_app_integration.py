"""Real streamlit.testing.v1.AppTest integration coverage for the dashboard —
runs the actual strix/dashboard/app.py script headlessly, not just its
extracted pure functions (see tests/test_dashboard_app.py for those)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

from streamlit.testing.v1 import AppTest


if TYPE_CHECKING:
    import pytest

_APP_PATH = str(Path(__file__).resolve().parents[1] / "strix" / "dashboard" / "app.py")


def test_app_shows_warning_when_no_report_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = tmp_path / "empty_run"
    run_dir.mkdir()
    monkeypatch.setenv("STRIX_DASHBOARD_RUN_DIR", str(run_dir))

    at = AppTest.from_file(_APP_PATH, default_timeout=15)
    at.run()
    at.sidebar.radio[0].set_value("Overview").run()

    assert not at.exception
    assert any("No report data" in w.value for w in at.warning)


def test_app_shows_warning_when_env_override_points_nowhere(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The env override always wins (no existence check) — load_report_data
    # then finds nothing there, same "no report data" warning as an empty
    # but real run dir, not a hard error.
    monkeypatch.setenv("STRIX_DASHBOARD_RUN_DIR", str(tmp_path / "does_not_exist"))

    at = AppTest.from_file(_APP_PATH, default_timeout=15)
    at.run()
    at.sidebar.radio[0].set_value("Overview").run()

    assert not at.exception
    assert any("No report data" in w.value for w in at.warning)


def test_app_shows_error_when_no_override_and_no_runs_anywhere(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("STRIX_DASHBOARD_RUN_DIR", raising=False)
    monkeypatch.chdir(tmp_path)

    at = AppTest.from_file(_APP_PATH, default_timeout=15)
    at.run()
    at.sidebar.radio[0].set_value("Overview").run()

    assert not at.exception
    assert any("No strix_runs" in e.value for e in at.error)


def test_app_renders_overview_with_live_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = tmp_path / "run1"
    reports_dir = run_dir / "reports"
    reports_dir.mkdir(parents=True)
    (reports_dir / "report_live.json").write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "id": "f1", "title": "SQLi", "severity": "Critical",
                        "cvss": {"score": 9.1}, "category": "injection",
                        "discovered_by": "web",
                    }
                ],
                "risk_score": 88.0,
                "overall_risk_rating": "Critical",
            }
        )
    )
    monkeypatch.setenv("STRIX_DASHBOARD_RUN_DIR", str(run_dir))

    at = AppTest.from_file(_APP_PATH, default_timeout=15)
    at.run()
    at.sidebar.radio[0].set_value("Overview").run()

    assert not at.exception
    assert any("Strix Security Dashboard" in t.value for t in at.title)
    assert any("Overview" in h.value for h in at.header)
    metric_values = [m.value for m in at.metric]
    assert "88.0/100" in metric_values


def test_app_default_page_is_new_scan_even_without_report_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Regression guard: New Scan / Live Terminal must be reachable even when
    # no run has ever produced a report — that's the whole point of being
    # able to launch a scan from a fresh dashboard.
    monkeypatch.setenv("STRIX_DASHBOARD_RUN_DIR", str(tmp_path / "does_not_exist"))

    at = AppTest.from_file(_APP_PATH, default_timeout=15)
    at.run()

    assert not at.exception
    assert any("New Scan" in h.value for h in at.header)
    assert not list(at.warning)
    assert not list(at.error)


def test_app_new_scan_page_has_target_input_and_start_button(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STRIX_DASHBOARD_RUN_DIR", str(tmp_path / "does_not_exist"))

    at = AppTest.from_file(_APP_PATH, default_timeout=15)
    at.run()

    assert any("Target" in ti.label for ti in at.text_input)
    assert any("Start Scan" in b.label for b in at.button)


def test_app_findings_page_lists_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = tmp_path / "run2"
    reports_dir = run_dir / "reports"
    reports_dir.mkdir(parents=True)
    (reports_dir / "report_live.json").write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "id": "f1", "title": "Reflected XSS", "severity": "High",
                        "cvss": {"score": 6.5}, "category": "xss", "discovered_by": "web",
                    }
                ],
            }
        )
    )
    monkeypatch.setenv("STRIX_DASHBOARD_RUN_DIR", str(run_dir))

    at = AppTest.from_file(_APP_PATH, default_timeout=15)
    at.run()
    at.sidebar.radio[0].set_value("Findings").run()

    assert not at.exception
    assert any("Reflected XSS" in exp.label for exp in at.expander)
