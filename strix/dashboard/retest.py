"""One-click retest: re-run a finding's PoC against a still-live sandbox
container, record the before/after result, and render the comparison.

Retest execution genuinely needs a live sandbox (the same docker container
the original scan used) — rather than fake success, this reports plainly
when no container is available (scan already cleaned up, none supplied)
instead of pretending a PoC ran.
"""

from __future__ import annotations

import json
import logging
import subprocess
import time
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

_FIXED_MARKERS = (
    "connection refused", "403 forbidden", "404 not found",
    "traceback", "exception", "error",
)
_DOCKER = "docker"


@dataclass
class RetestResult:
    finding_id: str
    finding_title: str
    executed_at: float = field(default_factory=time.time)
    container_available: bool = False
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    status: str = "not_run"  # "not_run" | "still_vulnerable" | "fixed" | "inconclusive"


def container_is_running(container_id: str) -> bool:
    result = subprocess.run(  # noqa: S603
        [_DOCKER, "inspect", "-f", "{{.State.Running}}", container_id],
        capture_output=True, text=True, check=False,
    )
    return result.returncode == 0 and result.stdout.strip() == "true"


def execute_poc(
    poc_code: str, container_id: str | None, timeout: int = 30
) -> tuple[int | None, str, str]:
    """Runs ``poc_code`` inside the sandbox container via ``docker exec``.

    Returns ``(exit_code, stdout, stderr)``; ``exit_code`` is ``None`` if no
    live container was available to run it in — callers must treat that as
    "not retested", never as "fixed".
    """
    if not poc_code.strip():
        return None, "", "No PoC code recorded for this finding."
    if not container_id or not container_is_running(container_id):
        return None, "", (
            "No live sandbox container available for this run — start a new scan "
            "or keep the container alive to enable retest."
        )
    try:
        result = subprocess.run(  # noqa: S603
            [_DOCKER, "exec", container_id, "python3", "-c", poc_code],
            capture_output=True, text=True, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired:
        return None, "", f"PoC execution timed out after {timeout}s"
    except OSError as exc:
        return None, "", f"Failed to execute PoC: {exc}"
    return result.returncode, result.stdout, result.stderr


def classify_result(exit_code: int | None, stdout: str, stderr: str) -> str:
    """Heuristic before/after classification: a clean exit with no
    error-shaped output means the PoC still works (``still_vulnerable``); a
    nonzero exit or an error/refusal-shaped message suggests the path is
    now blocked (``fixed``). Ambiguous cases fall to ``inconclusive`` for a
    human to read the raw output rather than trusting a guess."""
    if exit_code is None:
        return "not_run"
    combined = (stdout + stderr).lower()
    looks_broken = any(marker in combined for marker in _FIXED_MARKERS)
    if exit_code == 0 and not looks_broken:
        return "still_vulnerable"
    if exit_code != 0 or looks_broken:
        return "fixed"
    return "inconclusive"


def run_retest(finding: dict[str, Any], container_id: str | None) -> RetestResult:
    poc_code = finding.get("poc_code", "")
    exit_code, stdout, stderr = execute_poc(poc_code, container_id)
    status = "not_run" if exit_code is None else classify_result(exit_code, stdout, stderr)
    return RetestResult(
        finding_id=finding.get("id", ""),
        finding_title=finding.get("title", ""),
        container_available=exit_code is not None,
        exit_code=exit_code,
        stdout=stdout[:4000],
        stderr=stderr[:4000],
        status=status,
    )


def _retests_path(run_dir: Path) -> Path:
    return run_dir / "reports" / "retests.json"


def load_retests(run_dir: Path) -> list[dict[str, Any]]:
    path = _retests_path(run_dir)
    if not path.exists():
        return []
    try:
        return list(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError):
        return []


def record_retest_result(run_dir: Path, result: RetestResult) -> None:
    path = _retests_path(run_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    existing = load_retests(run_dir)
    existing.append(asdict(result))
    try:
        path.write_text(json.dumps(existing, indent=2), encoding="utf-8")
    except OSError:
        logger.exception("Failed to record retest result to %s", path)


def latest_retest_for(run_dir: Path, finding_id: str) -> dict[str, Any] | None:
    matching = [r for r in load_retests(run_dir) if r.get("finding_id") == finding_id]
    if not matching:
        return None
    return max(matching, key=lambda r: r.get("executed_at", 0))


def build_before_after(finding: dict[str, Any], retest: dict[str, Any] | None) -> dict[str, str]:
    before = (
        f"Vulnerable ({finding.get('severity', 'Unknown')}) — originally confirmed by "
        f"{finding.get('discovered_by', 'unknown')}"
    )
    if retest is None:
        after = "Not yet retested"
    elif retest.get("status") == "still_vulnerable":
        after = "Still Vulnerable — PoC succeeded again"
    elif retest.get("status") == "fixed":
        after = "Fixed — PoC no longer succeeds"
    elif retest.get("status") == "not_run":
        after = "Could not retest — no live sandbox available"
    else:
        after = "Inconclusive — manual review needed"
    return {"before": before, "after": after}


def render_retest_page(
    st: Any, report: dict[str, Any], run_dir: Path, container_id: str | None = None
) -> None:
    st.header("Retest")
    findings = report.get("findings", [])
    if not findings:
        st.info("No findings to retest.")
        return

    titles = [f"[{f.get('severity')}] {f.get('title')}" for f in findings]
    index = st.selectbox(
        "Select a finding to retest", options=range(len(findings)),
        format_func=lambda i: titles[i],
    )
    finding = findings[index]

    retest = latest_retest_for(run_dir, finding.get("id", ""))
    view = build_before_after(finding, retest)
    col1, col2 = st.columns(2)
    col1.metric("Before", view["before"])
    col2.metric("After", view["after"])

    if retest is not None and retest.get("status") not in ("not_run", None):
        with st.expander("Last retest output"):
            st.code(retest.get("stdout", "") + retest.get("stderr", ""))

    if st.button("Retest"):
        result = run_retest(finding, container_id)
        record_retest_result(run_dir, result)
        st.rerun()
