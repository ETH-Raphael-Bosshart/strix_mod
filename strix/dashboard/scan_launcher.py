"""Launches strix scans as background subprocesses from the dashboard, and
tracks/tails their live output for the "New Scan" / live-terminal pages.

Security: target/scan_mode/run_name are passed as separate argv elements to
``subprocess.Popen`` (never ``shell=True``, never string-interpolated into a
shell command) — whatever a dashboard user types as a target cannot break
out into a shell command, it can only ever be the value of ``--target``.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import signal
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from strix.core.paths import run_dir_for, runs_base_dir


_REPO_ROOT = Path(__file__).resolve().parents[2]
_STRIX_BIN = _REPO_ROOT / ".venv" / "bin" / "strix"
_SLUG_RE = re.compile(r"[^a-z0-9-]+")
_VALID_SCAN_MODES = ("quick", "standard", "deep")
_VALID_BACKENDS = ("claude-code", "codex", "local-llm")
_VALID_REMOTE_TYPES = ("ollama", "llamacpp", "vllm", "tabbyapi")


@dataclass
class LaunchResult:
    run_name: str
    pid: int
    log_path: Path


@dataclass
class ScanStatus:
    run_name: str
    target: str
    engagement: str
    scan_mode: str
    started_at: float
    pid: int
    running: bool
    plugins: list[str] = field(default_factory=list)
    plugin_categories: list[str] = field(default_factory=list)
    backend: str = "claude-code"
    workspace_mount: str = ""
    plan: bool = False


def _dashboard_state_dir(run_name: str) -> Path:
    return run_dir_for(run_name) / ".dashboard"


def _slugify(text: str) -> str:
    slug = _SLUG_RE.sub("-", text.lower()).strip("-")
    return slug[:40] or "scan"


def generate_dashboard_run_name(target: str) -> str:
    return f"dash-{_slugify(target)}-{secrets.token_hex(2)}"


def _strix_binary() -> str:
    """The installed console-script path if present (works from a systemd
    unit with a minimal PATH); falls back to the bare command name so this
    also works from a normal interactive shell during development."""
    return str(_STRIX_BIN) if _STRIX_BIN.exists() else "strix"


def launch_scan(
    target: str,
    scan_mode: str = "quick",
    engagement: str = "",
    run_name: str | None = None,
    report_format: str = "all",
    plugins: list[str] | None = None,
    plugin_categories: list[str] | None = None,
    backend: str = "claude-code",
    workspace_mount: str = "",
    plan: bool = False,
    local_llm_model: str = "",
    remote_host: str = "",
    remote_port: int = 11434,
    remote_type: str = "ollama",
    remote_auth: str = "",
) -> LaunchResult:
    if scan_mode not in _VALID_SCAN_MODES:
        raise ValueError(f"scan_mode must be one of {_VALID_SCAN_MODES}, got {scan_mode!r}")
    if backend not in _VALID_BACKENDS:
        raise ValueError(f"backend must be one of {_VALID_BACKENDS}, got {backend!r}")
    if remote_host and remote_type not in _VALID_REMOTE_TYPES:
        raise ValueError(f"remote_type must be one of {_VALID_REMOTE_TYPES}, got {remote_type!r}")
    if not target.strip():
        raise ValueError("target must not be empty")
    if workspace_mount and not Path(workspace_mount).expanduser().is_dir():
        raise ValueError(f"working directory {workspace_mount!r} is not a directory")

    run_name = run_name or generate_dashboard_run_name(target)
    if run_dir_for(run_name).exists():
        raise ValueError(f"run {run_name!r} already exists")

    state_dir = _dashboard_state_dir(run_name)
    state_dir.mkdir(parents=True, exist_ok=True)
    log_path = state_dir / "output.log"

    argv = [
        _strix_binary(),
        "--target", target,
        "--backend", backend,
        "-n",
        "--scan-mode", scan_mode,
        "--run-name", run_name,
        "--report-format", report_format,
    ]
    if plan:
        # The planner picks plugins itself from live discovery — a manual
        # --plugins selection would just be overwritten by ScanExecutor.
        argv.append("--plan")
    else:
        if plugins:
            argv += ["--plugins", ",".join(plugins)]
        if plugin_categories:
            argv += ["--plugin-category", ",".join(plugin_categories)]
    if workspace_mount:
        argv += ["--workspace-mount", workspace_mount]
    if backend == "local-llm":
        if local_llm_model:
            argv += ["--model", local_llm_model]
        if remote_host:
            argv += ["--remote-host", remote_host, "--remote-port", str(remote_port)]
            argv += ["--remote-type", remote_type]
            if remote_auth:
                argv += ["--remote-auth", remote_auth]

    with log_path.open("w", encoding="utf-8") as log_file:
        process = subprocess.Popen(  # noqa: S603
            argv,
            cwd=str(_REPO_ROOT),
            stdout=log_file,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )

    _write_launch_metadata(
        state_dir, run_name, target, scan_mode, engagement, process.pid, argv,
        plugins or [], plugin_categories or [], backend, workspace_mount, plan,
    )
    return LaunchResult(run_name=run_name, pid=process.pid, log_path=log_path)


def _write_launch_metadata(
    state_dir: Path,
    run_name: str,
    target: str,
    scan_mode: str,
    engagement: str,
    pid: int,
    argv: list[str],
    plugins: list[str] | None = None,
    plugin_categories: list[str] | None = None,
    backend: str = "claude-code",
    workspace_mount: str = "",
    plan: bool = False,
) -> None:
    metadata = {
        "run_name": run_name,
        "target": target,
        "scan_mode": scan_mode,
        "engagement": engagement,
        "pid": pid,
        "started_at": time.time(),
        "argv": argv,
        "plugins": plugins or [],
        "plugin_categories": plugin_categories or [],
        "backend": backend,
        "workspace_mount": workspace_mount,
        "plan": plan,
    }
    (state_dir / "launch.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")


def _pid_alive(pid: int) -> bool:
    """True if ``pid`` is still running.

    A scan process we launched becomes a zombie (still "exists" for
    ``os.kill(pid, 0)``) once it exits, until something calls ``waitpid()``
    on it — and since it's our child, that's our job, not the OS's. Opportu-
    nistically reap it first so a finished scan doesn't look alive forever.
    """
    if pid <= 0:
        return False
    try:
        reaped_pid, _status = os.waitpid(pid, os.WNOHANG)
        if reaped_pid == pid:
            return False
    except ChildProcessError:
        pass  # not our child (e.g. dashboard process restarted since launch)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # process exists, just owned by someone else
    return True


def get_status(run_name: str) -> ScanStatus | None:
    meta_path = _dashboard_state_dir(run_name) / "launch.json"
    if not meta_path.exists():
        return None
    try:
        meta: dict[str, Any] = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    pid = meta.get("pid", -1)
    return ScanStatus(
        run_name=run_name,
        target=meta.get("target", ""),
        engagement=meta.get("engagement", ""),
        scan_mode=meta.get("scan_mode", ""),
        started_at=meta.get("started_at", 0.0),
        pid=pid,
        running=_pid_alive(pid),
        plugins=meta.get("plugins", []),
        plugin_categories=meta.get("plugin_categories", []),
        backend=meta.get("backend", "claude-code"),
        workspace_mount=meta.get("workspace_mount", ""),
        plan=meta.get("plan", False),
    )


def tail_log(run_name: str, max_bytes: int = 12000) -> str:
    log_path = _dashboard_state_dir(run_name) / "output.log"
    if not log_path.exists():
        return ""
    data = log_path.read_bytes()
    if len(data) > max_bytes:
        data = data[-max_bytes:]
    return data.decode("utf-8", errors="replace")


def stop_scan(run_name: str) -> bool:
    status = get_status(run_name)
    if status is None or not status.running:
        return False
    try:
        os.killpg(os.getpgid(status.pid), signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        return False
    return True


def list_active_scans() -> list[ScanStatus]:
    base = runs_base_dir()
    if not base.is_dir():
        return []
    active = []
    for run_dir in base.iterdir():
        if not run_dir.is_dir():
            continue
        status = get_status(run_dir.name)
        if status is not None and status.running:
            active.append(status)
    return active
