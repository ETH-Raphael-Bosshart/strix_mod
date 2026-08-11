"""PR/MR gating: read a Strix JSON report (``--report-format json``), decide
pass/fail by severity threshold, and post a summary-table comment to the
PR/MR (GitHub or GitLab, auto-detected from the CI environment).

Reads the exact schema ``strix.reporting.models.PentestReport.to_dict()``
produces — ``finding["severity"]`` is one of the title-cased
``Severity`` enum values ("Critical", "High", "Medium", "Low",
"Informational"), not a freeform string.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

import requests


if TYPE_CHECKING:
    from collections.abc import Mapping

logger = logging.getLogger(__name__)

# Ordered low -> high severity, matching strix.reporting.models.Severity.
_SEVERITIES = ("Informational", "Low", "Medium", "High", "Critical")
_SEVERITY_RANK = {s: i for i, s in enumerate(_SEVERITIES)}
_FAIL_ON_CHOICES = ("critical", "high", "medium", "low")
_REQUEST_TIMEOUT_SECONDS = 15


def load_report(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def count_by_severity(report: dict[str, Any]) -> dict[str, int]:
    counts = dict.fromkeys(_SEVERITIES, 0)
    for finding in report.get("findings", []):
        severity = finding.get("severity", "Informational")
        if severity in counts:
            counts[severity] += 1
    return counts


def should_fail(counts: Mapping[str, int], fail_on: str) -> bool:
    """``fail_on`` is the lowercase CLI-facing name (critical/high/medium/low);
    fails if any finding at or above that severity exists."""
    threshold_severity = fail_on.capitalize() if fail_on != "info" else "Informational"
    threshold = _SEVERITY_RANK.get(threshold_severity, _SEVERITY_RANK["High"])
    return any(
        count > 0 for severity, count in counts.items() if _SEVERITY_RANK[severity] >= threshold
    )


def build_summary_table(counts: dict[str, int], findings: list[dict[str, Any]]) -> str:
    lines = ["## Strix Security Scan", "", "| Severity | Count |", "|---|---|"]
    lines.extend(
        f"| {severity} | {counts[severity]} |" for severity in reversed(_SEVERITIES)
    )
    top = sorted(
        findings, key=lambda f: _SEVERITY_RANK.get(f.get("severity", ""), 0), reverse=True
    )[:5]
    if top:
        lines.append("")
        lines.append("### Top findings")
        lines.extend(
            f"- **{f.get('severity', '?')}**: {f.get('title', '(untitled)')}"
            f" (`{f.get('target', '')}`)"
            for f in top
        )
    else:
        lines.append("")
        lines.append("No findings above Informational severity.")
    return "\n".join(lines)


def post_github_comment(body: str, *, repo: str, pr_number: int, token: str) -> None:
    url = f"https://api.github.com/repos/{repo}/issues/{pr_number}/comments"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
    resp = requests.post(
        url, json={"body": body}, headers=headers, timeout=_REQUEST_TIMEOUT_SECONDS
    )
    resp.raise_for_status()


def post_gitlab_comment(
    body: str, *, project_id: str, mr_iid: str, token: str, base_url: str = "https://gitlab.com"
) -> None:
    url = f"{base_url}/api/v4/projects/{project_id}/merge_requests/{mr_iid}/notes"
    headers = {"PRIVATE-TOKEN": token}
    resp = requests.post(
        url, json={"body": body}, headers=headers, timeout=_REQUEST_TIMEOUT_SECONDS
    )
    resp.raise_for_status()


def _github_pr_number_from_event(env: Mapping[str, str]) -> str | None:
    event_path = env.get("GITHUB_EVENT_PATH")
    if not event_path:
        return None
    try:
        payload = json.loads(Path(event_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    number = payload.get("pull_request", {}).get("number") or payload.get("number")
    return str(number) if number is not None else None


def detect_and_post_comment(body: str, env: Mapping[str, str] | None = None) -> bool:
    """Best-effort: posts to GitHub or GitLab if the right env vars are
    present. Returns False (never raises) if nothing's configured or the
    post fails — gating must never hard-fail just because commenting isn't
    set up."""
    env = env if env is not None else dict(os.environ)

    token = env.get("GITHUB_TOKEN")
    repo = env.get("GITHUB_REPOSITORY")
    pr_number = env.get("PR_NUMBER") or _github_pr_number_from_event(env)
    if token and repo and pr_number:
        try:
            post_github_comment(body, repo=repo, pr_number=int(pr_number), token=token)
        except Exception:
            logger.exception("Failed to post GitHub PR comment")
            return False
        else:
            return True

    gitlab_token = env.get("GITLAB_PR_TOKEN")
    project_id = env.get("CI_PROJECT_ID")
    mr_iid = env.get("CI_MERGE_REQUEST_IID")
    if gitlab_token and project_id and mr_iid:
        try:
            post_gitlab_comment(
                body,
                project_id=project_id,
                mr_iid=mr_iid,
                token=gitlab_token,
                base_url=env.get("CI_SERVER_URL", "https://gitlab.com"),
            )
        except Exception:
            logger.exception("Failed to post GitLab MR comment")
            return False
        else:
            return True

    return False


def run_gate(
    report_path: Path,
    fail_on: str = "high",
    *,
    post_comment: bool = True,
    env: Mapping[str, str] | None = None,
) -> int:
    """Returns the process exit code: 0 = pass, 1 = a finding at/above
    ``fail_on`` severity exists."""
    report = load_report(report_path)
    counts = count_by_severity(report)
    findings = report.get("findings", [])
    summary = build_summary_table(counts, findings)
    if post_comment:
        detect_and_post_comment(summary, env=env)
    return 1 if should_fail(counts, fail_on) else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gate a PR/MR on Strix scan findings.")
    parser.add_argument("--report", type=Path, required=True, help="Path to report.json")
    parser.add_argument("--fail-on", choices=_FAIL_ON_CHOICES, default="high")
    parser.add_argument(
        "--no-comment", action="store_true", help="Skip posting the summary as a PR/MR comment"
    )
    args = parser.parse_args(argv)
    return run_gate(args.report, args.fail_on, post_comment=not args.no_comment)


if __name__ == "__main__":
    sys.exit(main())
