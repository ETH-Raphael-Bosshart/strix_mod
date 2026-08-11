"""Tests for strix.ci (Group 4: GitHub Action / GitLab CI generators + PR gating)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
import requests
import yaml

from strix.ci.github_action import generate_github_action
from strix.ci.gitlab_ci import generate_gitlab_ci
from strix.ci.pr_gating import (
    build_summary_table,
    count_by_severity,
    detect_and_post_comment,
    load_report,
    post_github_comment,
    post_gitlab_comment,
    run_gate,
    should_fail,
)


if TYPE_CHECKING:
    from pathlib import Path


# --- github_action.py ---------------------------------------------------


def test_generate_github_action_produces_valid_yaml() -> None:
    workflow = generate_github_action()
    parsed = yaml.safe_load(workflow)
    assert "jobs" in parsed
    assert "strix-scan" in parsed["jobs"]


def test_generate_github_action_uses_real_cli_flags() -> None:
    workflow = generate_github_action(scan_mode="deep", fail_on="critical")
    assert "--scan-mode deep" in workflow
    assert "--scope-mode auto" in workflow
    assert "--report-format json" in workflow
    assert "--fail-on critical" in workflow
    # Flags that don't exist in the real CLI must never appear.
    assert "--whitebox" not in workflow
    assert "--format github-comment" not in workflow


def test_generate_github_action_checkout_has_full_history() -> None:
    workflow = generate_github_action()
    parsed = yaml.safe_load(workflow)
    steps = parsed["jobs"]["strix-scan"]["steps"]
    checkout = next(s for s in steps if s.get("uses", "").startswith("actions/checkout"))
    assert checkout["with"]["fetch-depth"] == 0


def test_generate_github_action_custom_branches() -> None:
    workflow = generate_github_action(branches=["main", "develop"])
    parsed = yaml.safe_load(workflow)
    # PyYAML (1.1 resolver) parses the bare `on:` key as boolean True, not
    # the string "on" — a well-known GitHub Actions/YAML gotcha, not a bug
    # in the generated workflow (GitHub's own parser handles it as a key).
    assert parsed[True]["pull_request"]["branches"] == ["main", "develop"]


def test_generate_github_action_rejects_invalid_scan_mode() -> None:
    with pytest.raises(ValueError, match="scan_mode"):
        generate_github_action(scan_mode="turbo")


def test_generate_github_action_rejects_invalid_fail_on() -> None:
    with pytest.raises(ValueError, match="fail_on"):
        generate_github_action(fail_on="meh")


# --- gitlab_ci.py ---------------------------------------------------------


def test_generate_gitlab_ci_produces_valid_yaml() -> None:
    ci_config = generate_gitlab_ci()
    parsed = yaml.safe_load(ci_config)
    assert "strix-scan" in parsed
    assert parsed["strix-scan"]["stage"] == "test"


def test_generate_gitlab_ci_single_variables_block() -> None:
    # Regression guard: an earlier draft emitted two `variables:` keys in
    # the same job, which is invalid YAML (last one silently wins).
    ci_config = generate_gitlab_ci()
    parsed = yaml.safe_load(ci_config)
    variables = parsed["strix-scan"]["variables"]
    assert variables["GIT_DEPTH"] == "0"
    assert "STRIX_LLM" in variables


def test_generate_gitlab_ci_uses_real_cli_flags() -> None:
    ci_config = generate_gitlab_ci(scan_mode="standard", fail_on="medium")
    assert "--scan-mode standard" in ci_config
    assert "--scope-mode auto" in ci_config
    assert "--fail-on medium" in ci_config


def test_generate_gitlab_ci_rejects_invalid_scan_mode() -> None:
    with pytest.raises(ValueError, match="scan_mode"):
        generate_gitlab_ci(scan_mode="bogus")


# --- pr_gating.py: severity counting / gating logic -----------------------


def _report(*severities: str) -> dict[str, Any]:
    return {
        "findings": [
            {"title": f"f{i}", "severity": s, "target": "x"} for i, s in enumerate(severities)
        ]
    }


def test_count_by_severity_tallies_all_five_buckets() -> None:
    report = _report("Critical", "High", "High", "Medium", "Low", "Informational")
    counts = count_by_severity(report)
    assert counts == {
        "Informational": 1, "Low": 1, "Medium": 1, "High": 2, "Critical": 1,
    }


def test_count_by_severity_empty_report() -> None:
    assert count_by_severity({"findings": []}) == dict.fromkeys(
        ("Informational", "Low", "Medium", "High", "Critical"), 0
    )


@pytest.mark.parametrize(
    ("severities", "fail_on", "expected"),
    [
        (("Critical",), "high", True),
        (("High",), "high", True),
        (("Medium",), "high", False),
        (("Medium",), "medium", True),
        (("Low", "Informational"), "high", False),
        ((), "critical", False),
        (("Critical",), "critical", True),
    ],
)
def test_should_fail_threshold_logic(
    severities: tuple[str, ...], fail_on: str, expected: bool
) -> None:
    counts = count_by_severity(_report(*severities))
    assert should_fail(counts, fail_on) is expected


def test_load_report_reads_json(tmp_path: Path) -> None:
    path = tmp_path / "report.json"
    path.write_text(json.dumps({"findings": []}))
    assert load_report(path) == {"findings": []}


def test_build_summary_table_includes_counts_and_top_findings() -> None:
    report = _report("Critical", "High")
    findings = report["findings"]
    findings[0]["title"] = "SQL Injection in /login"
    counts = count_by_severity(report)
    table = build_summary_table(counts, findings)
    assert "| Critical | 1 |" in table
    assert "SQL Injection in /login" in table


def test_build_summary_table_no_findings_message() -> None:
    table = build_summary_table(count_by_severity({"findings": []}), [])
    assert "No findings above Informational severity." in table


# --- pr_gating.py: comment posting -----------------------------------------


class _FakeResponse:
    def __init__(self, status_code: int = 200) -> None:
        self.status_code = status_code

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"status {self.status_code}")


def test_post_github_comment_calls_correct_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    captured = {}

    def fake_post(url: str, json: Any, headers: dict[str, str], **_kwargs: Any) -> _FakeResponse:
        captured["url"] = url
        captured["json"] = json
        captured["headers"] = headers
        return _FakeResponse()

    monkeypatch.setattr(requests, "post", fake_post)
    post_github_comment("hello", repo="acme/widget", pr_number=42, token="tok")

    assert captured["url"] == "https://api.github.com/repos/acme/widget/issues/42/comments"
    assert captured["json"] == {"body": "hello"}
    assert captured["headers"]["Authorization"] == "Bearer tok"


def test_post_gitlab_comment_calls_correct_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    captured = {}

    def fake_post(url: str, json: Any, headers: dict[str, str], **_kwargs: Any) -> _FakeResponse:
        captured["url"] = url
        captured["headers"] = headers
        return _FakeResponse()

    monkeypatch.setattr(requests, "post", fake_post)
    post_gitlab_comment("hello", project_id="123", mr_iid="7", token="tok")

    assert captured["url"] == "https://gitlab.com/api/v4/projects/123/merge_requests/7/notes"
    assert captured["headers"]["PRIVATE-TOKEN"] == "tok"


def test_detect_and_post_comment_prefers_github(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []
    monkeypatch.setattr(requests, "post", lambda *a, **k: calls.append(a) or _FakeResponse())
    env = {"GITHUB_TOKEN": "tok", "GITHUB_REPOSITORY": "acme/widget", "PR_NUMBER": "5"}

    posted = detect_and_post_comment("body", env=env)

    assert posted is True
    assert len(calls) == 1
    assert "github.com" in calls[0][0]


def test_detect_and_post_comment_falls_back_to_gitlab(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []
    monkeypatch.setattr(requests, "post", lambda *a, **k: calls.append(a) or _FakeResponse())
    env = {
        "GITLAB_PR_TOKEN": "tok", "CI_PROJECT_ID": "1", "CI_MERGE_REQUEST_IID": "2",
    }

    posted = detect_and_post_comment("body", env=env)

    assert posted is True
    assert "gitlab.com" in calls[0][0]


def test_detect_and_post_comment_no_env_returns_false() -> None:
    assert detect_and_post_comment("body", env={}) is False


def test_detect_and_post_comment_network_failure_returns_false_not_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_post(*_a: Any, **_k: Any) -> _FakeResponse:
        raise requests.ConnectionError

    monkeypatch.setattr(requests, "post", fake_post)
    env = {"GITHUB_TOKEN": "tok", "GITHUB_REPOSITORY": "acme/widget", "PR_NUMBER": "5"}
    assert detect_and_post_comment("body", env=env) is False


# --- run_gate: end-to-end exit code ------------------------------------------


def test_run_gate_returns_zero_when_below_threshold(tmp_path: Path) -> None:
    path = tmp_path / "report.json"
    path.write_text(json.dumps(_report("Low")))
    assert run_gate(path, fail_on="high", post_comment=False) == 0


def test_run_gate_returns_one_when_at_or_above_threshold(tmp_path: Path) -> None:
    path = tmp_path / "report.json"
    path.write_text(json.dumps(_report("Critical")))
    assert run_gate(path, fail_on="high", post_comment=False) == 1


def test_run_gate_posts_comment_when_enabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = []
    monkeypatch.setattr(requests, "post", lambda *a, **k: calls.append(a) or _FakeResponse())
    path = tmp_path / "report.json"
    path.write_text(json.dumps(_report("Low")))

    run_gate(
        path, fail_on="high", post_comment=True,
        env={"GITHUB_TOKEN": "t", "GITHUB_REPOSITORY": "a/b", "PR_NUMBER": "1"},
    )

    assert len(calls) == 1
