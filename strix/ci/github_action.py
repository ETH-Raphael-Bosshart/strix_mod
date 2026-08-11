"""Generates .github/workflows/strix-security.yml.

Uses only CLI flags that actually exist today: ``--scope-mode auto`` is
Strix's built-in PR diff-scope detection (reads GITHUB_BASE_REF /
GITHUB_EVENT_PATH itself, no extra flag needed), and ``--report-format
json`` (the machine-readable export ``strix.ci.pr_gating`` reads).
"""

from __future__ import annotations


_VALID_SCAN_MODES = ("quick", "standard", "deep")
_VALID_FAIL_ON = ("critical", "high", "medium", "low")


def generate_github_action(
    scan_mode: str = "quick",
    fail_on: str = "high",
    branches: list[str] | None = None,
) -> str:
    if scan_mode not in _VALID_SCAN_MODES:
        raise ValueError(f"scan_mode must be one of {_VALID_SCAN_MODES}, got {scan_mode!r}")
    if fail_on not in _VALID_FAIL_ON:
        raise ValueError(f"fail_on must be one of {_VALID_FAIL_ON}, got {fail_on!r}")

    branch_list = ", ".join(branches or ["main"])
    run_name = "ci-${{ github.run_id }}"

    return f"""\
name: Strix Security Scan

on:
  pull_request:
    branches: [{branch_list}]

jobs:
  strix-scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      - name: Checkout (full history required for PR diff-scope)
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install Strix
        run: pip install strix-agent

      - name: Run Strix scan
        env:
          STRIX_LLM: ${{{{ secrets.STRIX_LLM }}}}
          LLM_API_KEY: ${{{{ secrets.LLM_API_KEY }}}}
        run: |
          strix --target . -n --scan-mode {scan_mode} --scope-mode auto \\
                --report-format json --run-name {run_name}

      - name: Gate PR on findings
        if: always()
        env:
          GITHUB_TOKEN: ${{{{ secrets.GITHUB_TOKEN }}}}
        run: |
          python -m strix.ci.pr_gating \\
                 --report strix_runs/{run_name}/reports/report.json \\
                 --fail-on {fail_on}
"""


DEFAULT_WORKFLOW_PATH = ".github/workflows/strix-security.yml"
