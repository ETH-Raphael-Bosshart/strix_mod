"""Tests for --run-name (fresh-run name override, used by the dashboard's
scan launcher to know which strix_runs/<name>/ directory to tail)."""

from __future__ import annotations

import argparse
from typing import TYPE_CHECKING

import pytest

from strix.interface.scan_setup import prepare_run


if TYPE_CHECKING:
    from pathlib import Path


def _args(**overrides: object) -> argparse.Namespace:
    base = argparse.Namespace(
        resume=None,
        requested_run_name=None,
        targets_info=[{"type": "web_application", "details": {}, "original": "https://x"}],
        scope_mode="full",  # skips diff-scope resolution entirely
        diff_base=None,
        non_interactive=True,
        scan_mode="quick",
        instruction=None,
    )
    for key, value in overrides.items():
        setattr(base, key, value)
    return base


def test_requested_run_name_used_verbatim(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    args = _args(requested_run_name="my-custom-run")
    prepare_run(args)
    assert args.run_name == "my-custom-run"


def test_no_requested_run_name_falls_back_to_generated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    args = _args(requested_run_name=None)
    prepare_run(args)
    assert args.run_name != "my-custom-run"
    assert args.run_name  # non-empty, auto-generated


def test_requested_run_name_allows_bare_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The dashboard pre-creates ``strix_runs/<name>/.dashboard/`` for its own
    launch metadata/log before invoking the CLI with ``--run-name`` — that
    bare directory (no run.json yet) must NOT be treated as a taken name."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "strix_runs" / "taken" / ".dashboard").mkdir(parents=True)
    args = _args(requested_run_name="taken")
    prepare_run(args)
    assert args.run_name == "taken"


def test_requested_run_name_rejects_existing_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    run_dir = tmp_path / "strix_runs" / "taken"
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text("{}")
    args = _args(requested_run_name="taken")
    with pytest.raises(ValueError, match="already exists"):
        prepare_run(args)


def test_resume_ignores_requested_run_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    args = _args(resume="old-run", requested_run_name="should-be-ignored")
    prepare_run(args)
    assert args.run_name == "old-run"
