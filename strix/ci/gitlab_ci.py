"""Generates a .gitlab-ci.yml job that runs Strix on merge requests.

Same real-flags approach as ``strix.ci.github_action``: ``--scope-mode
auto`` autodetects GitLab's merge-request env vars, ``--report-format
json`` feeds ``strix.ci.pr_gating`` for the pass/fail decision + MR comment.
"""

from __future__ import annotations


_VALID_SCAN_MODES = ("quick", "standard", "deep")
_VALID_FAIL_ON = ("critical", "high", "medium", "low")


def generate_gitlab_ci(scan_mode: str = "quick", fail_on: str = "high") -> str:
    if scan_mode not in _VALID_SCAN_MODES:
        raise ValueError(f"scan_mode must be one of {_VALID_SCAN_MODES}, got {scan_mode!r}")
    if fail_on not in _VALID_FAIL_ON:
        raise ValueError(f"fail_on must be one of {_VALID_FAIL_ON}, got {fail_on!r}")

    run_name = "ci-$CI_PIPELINE_ID"

    return f"""\
strix-scan:
  stage: test
  image: python:3.12-slim
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
  variables:
    GIT_DEPTH: "0"
    STRIX_LLM: $STRIX_LLM
    LLM_API_KEY: $LLM_API_KEY
    GITLAB_PR_TOKEN: $GITLAB_PR_TOKEN
  before_script:
    - pip install strix-agent
  script:
    - strix --target . -n --scan-mode {scan_mode} --scope-mode auto
      --report-format json --run-name "{run_name}"
    - python -m strix.ci.pr_gating
      --report "strix_runs/{run_name}/reports/report.json" --fail-on {fail_on}
"""


DEFAULT_CI_FILE_PATH = ".gitlab-ci.yml"
