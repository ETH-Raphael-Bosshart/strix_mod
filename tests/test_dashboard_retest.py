"""Tests for strix.dashboard.retest (Group 6)."""

from __future__ import annotations

import subprocess
from typing import TYPE_CHECKING, Any

from strix.dashboard.retest import (
    RetestResult,
    build_before_after,
    classify_result,
    container_is_running,
    execute_poc,
    latest_retest_for,
    load_retests,
    record_retest_result,
    render_retest_page,
    run_retest,
)


if TYPE_CHECKING:
    from pathlib import Path

    import pytest


class _FakeCompletedProcess:
    def __init__(self, returncode: int = 0, stdout: str = "", stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _finding(**overrides: Any) -> dict[str, Any]:
    base = {"id": "f1", "title": "SQLi", "severity": "High", "poc_code": "print('vulnerable')"}
    base.update(overrides)
    return base


# --- container_is_running ----------------------------------------------------


def test_container_is_running_true(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        subprocess, "run", lambda *a, **k: _FakeCompletedProcess(0, stdout="true\n")
    )
    assert container_is_running("abc123") is True


def test_container_is_running_false_when_stopped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        subprocess, "run", lambda *a, **k: _FakeCompletedProcess(0, stdout="false\n")
    )
    assert container_is_running("abc123") is False


def test_container_is_running_false_on_inspect_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _FakeCompletedProcess(1))
    assert container_is_running("nonexistent") is False


# --- execute_poc ---------------------------------------------------------------


def test_execute_poc_no_poc_code_returns_none() -> None:
    exit_code, stdout, stderr = execute_poc("", container_id="abc")
    assert exit_code is None
    assert "No PoC code" in stderr


def test_execute_poc_no_container_id_returns_none() -> None:
    exit_code, stdout, stderr = execute_poc("print(1)", container_id=None)
    assert exit_code is None
    assert "No live sandbox" in stderr


def test_execute_poc_container_not_running_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "strix.dashboard.retest.container_is_running", lambda _cid: False
    )
    exit_code, stdout, stderr = execute_poc("print(1)", container_id="abc")
    assert exit_code is None
    assert "No live sandbox" in stderr


def test_execute_poc_runs_via_docker_exec(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("strix.dashboard.retest.container_is_running", lambda _cid: True)
    captured = {}

    def fake_run(cmd: list[str], **_kwargs: Any) -> _FakeCompletedProcess:
        captured["cmd"] = cmd
        return _FakeCompletedProcess(0, stdout="vulnerable output")

    monkeypatch.setattr(subprocess, "run", fake_run)
    exit_code, stdout, stderr = execute_poc("print('x')", container_id="abc123")

    assert exit_code == 0
    assert stdout == "vulnerable output"
    assert captured["cmd"] == ["docker", "exec", "abc123", "python3", "-c", "print('x')"]


def test_execute_poc_timeout_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("strix.dashboard.retest.container_is_running", lambda _cid: True)

    def fake_run(*_a: Any, **_k: Any) -> _FakeCompletedProcess:
        raise subprocess.TimeoutExpired(cmd="docker", timeout=30)

    monkeypatch.setattr(subprocess, "run", fake_run)
    exit_code, _stdout, stderr = execute_poc("print(1)", container_id="abc", timeout=30)
    assert exit_code is None
    assert "timed out" in stderr


# --- classify_result ------------------------------------------------------------


def test_classify_result_not_run_when_no_exit_code() -> None:
    assert classify_result(None, "", "") == "not_run"


def test_classify_result_still_vulnerable_on_clean_exit() -> None:
    assert classify_result(0, "vulnerable output here", "") == "still_vulnerable"


def test_classify_result_fixed_on_nonzero_exit() -> None:
    assert classify_result(1, "", "some failure") == "fixed"


def test_classify_result_fixed_on_error_marker_even_with_zero_exit() -> None:
    assert classify_result(0, "Connection refused", "") == "fixed"


# --- run_retest ------------------------------------------------------------------


def test_run_retest_no_container_gives_not_run_status() -> None:
    result = run_retest(_finding(), container_id=None)
    assert result.status == "not_run"
    assert result.container_available is False


def test_run_retest_with_working_container(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("strix.dashboard.retest.container_is_running", lambda _cid: True)
    monkeypatch.setattr(
        subprocess, "run", lambda *_a, **_k: _FakeCompletedProcess(0, stdout="still vulnerable")
    )
    result = run_retest(_finding(), container_id="abc")
    assert result.status == "still_vulnerable"
    assert result.finding_id == "f1"


# --- persistence ------------------------------------------------------------------


def test_record_and_load_retest_result(tmp_path: Path) -> None:
    result = RetestResult(finding_id="f1", finding_title="SQLi", status="fixed")
    record_retest_result(tmp_path, result)

    loaded = load_retests(tmp_path)
    assert len(loaded) == 1
    assert loaded[0]["finding_id"] == "f1"
    assert loaded[0]["status"] == "fixed"


def test_record_retest_result_appends(tmp_path: Path) -> None:
    record_retest_result(
        tmp_path, RetestResult(finding_id="f1", finding_title="a", executed_at=1.0)
    )
    record_retest_result(
        tmp_path, RetestResult(finding_id="f1", finding_title="a", executed_at=2.0)
    )
    assert len(load_retests(tmp_path)) == 2


def test_load_retests_empty_without_file(tmp_path: Path) -> None:
    assert load_retests(tmp_path) == []


def test_load_retests_handles_corrupt_file(tmp_path: Path) -> None:
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    (reports_dir / "retests.json").write_text("not json")
    assert load_retests(tmp_path) == []


def test_latest_retest_for_returns_most_recent(tmp_path: Path) -> None:
    record_retest_result(
        tmp_path,
        RetestResult(
            finding_id="f1", finding_title="a", executed_at=1.0, status="still_vulnerable"
        ),
    )
    record_retest_result(
        tmp_path, RetestResult(finding_id="f1", finding_title="a", executed_at=5.0, status="fixed")
    )
    latest = latest_retest_for(tmp_path, "f1")
    assert latest is not None
    assert latest["status"] == "fixed"


def test_latest_retest_for_none_when_no_match(tmp_path: Path) -> None:
    assert latest_retest_for(tmp_path, "nonexistent") is None


# --- build_before_after -----------------------------------------------------------


def test_build_before_after_not_yet_retested() -> None:
    view = build_before_after(_finding(), None)
    assert view["after"] == "Not yet retested"
    assert "Vulnerable" in view["before"]


def test_build_before_after_still_vulnerable() -> None:
    view = build_before_after(_finding(), {"status": "still_vulnerable"})
    assert "Still Vulnerable" in view["after"]


def test_build_before_after_fixed() -> None:
    view = build_before_after(_finding(), {"status": "fixed"})
    assert "Fixed" in view["after"]


def test_build_before_after_not_run() -> None:
    view = build_before_after(_finding(), {"status": "not_run"})
    assert "no live sandbox" in view["after"].lower()


def test_build_before_after_inconclusive() -> None:
    view = build_before_after(_finding(), {"status": "inconclusive"})
    assert "Inconclusive" in view["after"]


# --- render_retest_page (fake streamlit double) ----------------------------------


class _FakeColumn:
    def __init__(self, recorder: list[tuple[str, tuple[Any, ...]]]) -> None:
        self._recorder = recorder

    def metric(self, *args: Any) -> None:
        self._recorder.append(("metric", args))


class _FakeExpander:
    def __init__(self, recorder: list[tuple[str, tuple[Any, ...]]]) -> None:
        self._recorder = recorder

    def __enter__(self) -> _FakeExpander:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class FakeStreamlit:
    def __init__(self, button_clicked: bool = False) -> None:
        self.calls: list[tuple[str, tuple[Any, ...]]] = []
        self._button_clicked = button_clicked

    def header(self, *a: Any) -> None:
        self.calls.append(("header", a))

    def info(self, *a: Any) -> None:
        self.calls.append(("info", a))

    def write(self, *a: Any) -> None:
        self.calls.append(("write", a))

    def code(self, *a: Any) -> None:
        self.calls.append(("code", a))

    def columns(self, n: int) -> tuple[_FakeColumn, ...]:
        return tuple(_FakeColumn(self.calls) for _ in range(n))

    def selectbox(self, label: str, options: Any = (), **_k: Any) -> Any:
        self.calls.append(("selectbox", (label,)))
        return next(iter(options), None)

    def expander(self, *_a: Any) -> _FakeExpander:
        return _FakeExpander(self.calls)

    def button(self, *a: Any) -> bool:
        self.calls.append(("button", a))
        return self._button_clicked

    def rerun(self) -> None:
        self.calls.append(("rerun", ()))


def test_render_retest_page_empty_findings_shows_info(tmp_path: Path) -> None:
    st = FakeStreamlit()
    render_retest_page(st, {"findings": []}, tmp_path)
    assert any(c[0] == "info" for c in st.calls)


def test_render_retest_page_shows_before_after_metrics(tmp_path: Path) -> None:
    st = FakeStreamlit()
    render_retest_page(st, {"findings": [_finding()]}, tmp_path)
    metric_calls = [c for c in st.calls if c[0] == "metric"]
    assert any(c[1][0] == "Before" for c in metric_calls)
    assert any(c[1][0] == "After" for c in metric_calls)


def test_render_retest_page_button_triggers_retest_and_records(tmp_path: Path) -> None:
    st = FakeStreamlit(button_clicked=True)
    render_retest_page(st, {"findings": [_finding()]}, tmp_path, container_id=None)

    assert any(c[0] == "rerun" for c in st.calls)
    assert len(load_retests(tmp_path)) == 1
