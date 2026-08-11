"""Tests for strix.dashboard.scan_launcher."""

from __future__ import annotations

import os
import time
from typing import TYPE_CHECKING

import pytest

from strix.dashboard.scan_launcher import (
    ScanStatus,
    _dashboard_state_dir,
    _pid_alive,
    _write_launch_metadata,
    generate_dashboard_run_name,
    get_status,
    launch_scan,
    list_active_scans,
    stop_scan,
    tail_log,
)


if TYPE_CHECKING:
    from pathlib import Path


def _long_running_stub(tmp_path: Path) -> str:
    """A stand-in binary that ignores argv entirely (unlike ``yes``, which
    treats leading ``--flag``-shaped args as its own options and exits 1) and
    just loops forever until killed."""
    script = tmp_path / "fake_long_running.sh"
    script.write_text("#!/bin/sh\nwhile true; do sleep 0.1; done\n")
    script.chmod(0o755)
    return str(script)


# --- pure helpers -------------------------------------------------------


def test_generate_dashboard_run_name_is_slugified_and_unique() -> None:
    name1 = generate_dashboard_run_name("https://example.com/path?query=1")
    name2 = generate_dashboard_run_name("https://example.com/path?query=1")
    assert name1.startswith("dash-https-example-com")
    assert name1 != name2  # random suffix


def test_generate_dashboard_run_name_handles_empty_slug() -> None:
    name = generate_dashboard_run_name("???")
    assert name.startswith("dash-scan-")


def test_pid_alive_true_for_current_process() -> None:
    assert _pid_alive(os.getpid()) is True


def test_pid_alive_false_for_bogus_pid() -> None:
    # PID 2**31-1 is never a real process.
    assert _pid_alive(2**31 - 1) is False


def test_pid_alive_false_for_zero_or_negative() -> None:
    assert _pid_alive(0) is False
    assert _pid_alive(-5) is False


# --- launch_scan validation (no real subprocess needed for these) ----------


def test_launch_scan_rejects_invalid_scan_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError, match="scan_mode"):
        launch_scan("https://example.com", scan_mode="turbo")


def test_launch_scan_rejects_empty_target(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError, match="target"):
        launch_scan("   ")


def test_launch_scan_rejects_existing_run_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "strix_runs" / "taken").mkdir(parents=True)
    with pytest.raises(ValueError, match="already exists"):
        launch_scan("https://example.com", run_name="taken")


# --- launch_scan actually spawning a process (use `true`/`sleep` stand-ins) --


def test_launch_scan_writes_metadata_and_starts_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    # Swap the real strix binary for a harmless stand-in so this test
    # doesn't actually launch a scan.
    monkeypatch.setattr("strix.dashboard.scan_launcher._strix_binary", lambda: "true")

    result = launch_scan("https://example.com", scan_mode="quick", run_name="dash-test-1")

    assert result.run_name == "dash-test-1"
    assert result.pid > 0
    status = get_status("dash-test-1")
    assert status is not None
    assert status.target == "https://example.com"
    assert status.scan_mode == "quick"

    time.sleep(0.3)  # let the "true" stand-in exit
    assert get_status("dash-test-1").running is False  # type: ignore[union-attr]


def test_get_status_none_when_never_launched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert get_status("never-launched") is None


def test_get_status_handles_corrupt_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    state_dir = _dashboard_state_dir("broken-run")
    state_dir.mkdir(parents=True)
    (state_dir / "launch.json").write_text("not json")
    assert get_status("broken-run") is None


def test_tail_log_empty_without_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert tail_log("never-launched") == ""


def test_tail_log_returns_last_bytes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    state_dir = _dashboard_state_dir("log-run")
    state_dir.mkdir(parents=True)
    (state_dir / "output.log").write_text("A" * 100 + "B" * 50)
    assert tail_log("log-run", max_bytes=50) == "B" * 50


def test_stop_scan_false_when_not_running(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert stop_scan("never-launched") is False


def test_stop_scan_terminates_running_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "strix.dashboard.scan_launcher._strix_binary", lambda: _long_running_stub(tmp_path)
    )

    launch_scan("https://example.com", run_name="dash-stop-test")
    assert get_status("dash-stop-test").running is True  # type: ignore[union-attr]

    assert stop_scan("dash-stop-test") is True
    time.sleep(0.3)
    status = get_status("dash-stop-test")
    assert status is not None
    assert status.running is False


def test_list_active_scans_includes_running_and_excludes_finished(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "strix.dashboard.scan_launcher._strix_binary", lambda: _long_running_stub(tmp_path)
    )
    launch_scan("https://slow.example.com", run_name="dash-active")

    monkeypatch.setattr("strix.dashboard.scan_launcher._strix_binary", lambda: "true")
    launch_scan("https://fast.example.com", run_name="dash-finished")
    time.sleep(0.3)

    active_names = {s.run_name for s in list_active_scans()}
    assert "dash-active" in active_names
    assert "dash-finished" not in active_names

    stop_scan("dash-active")


def test_list_active_scans_empty_without_runs_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert list_active_scans() == []


def test_write_launch_metadata_roundtrip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    state_dir = _dashboard_state_dir("meta-run")
    state_dir.mkdir(parents=True)
    _write_launch_metadata(state_dir, "meta-run", "https://x", "deep", "acme", 12345, ["strix"])
    status = get_status("meta-run")
    assert status == ScanStatus(
        run_name="meta-run", target="https://x", engagement="acme", scan_mode="deep",
        started_at=status.started_at, pid=12345, running=False,  # type: ignore[union-attr]
    )
