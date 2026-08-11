"""Streamlit live dashboard: Overview / Findings / Agents / Timeline / Retest.

Run with: ``streamlit run strix/dashboard/app.py``
(optionally ``STRIX_DASHBOARD_RUN_DIR=strix_runs/<name>`` to pick a specific
run; defaults to the most recently active one — same resolution
``strix --resume`` without an explicit name uses).

Data loading/computation is kept in plain functions, independent of
Streamlit, so it's testable with plain pytest; ``render_*_page`` functions
take ``st`` as an explicit parameter rather than importing streamlit at
module scope, so they can be exercised with a lightweight fake in tests
too — real rendering is covered separately via
``streamlit.testing.v1.AppTest``.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from strix.core.paths import latest_run_dir, run_dir_for
from strix.dashboard.engagements import load_engagements
from strix.dashboard.retest import render_retest_page
from strix.dashboard.scan_launcher import (
    get_status,
    launch_scan,
    list_active_scans,
    stop_scan,
    tail_log,
)
from strix.dashboard.theme import SEVERITY_DOT, inject_theme, render_banner, render_scan_progress
from strix.plugins.registry import PluginRegistry
from strix.report.writer import read_run_record


try:
    # Optional: only present when the `claude-code` extra (mcp, uvicorn, ...)
    # is installed. The dashboard itself works fine without it — the live
    # progress panel this powers just no-ops for agent-graph-only installs.
    from strix.backends.claude_code import run_history
except ImportError:
    run_history = None  # type: ignore[assignment]


_PLUGIN_CATEGORY_ORDER = ("recon", "web", "cloud", "exploit", "ad", "traffic", "ai_redteam")
_PLUGIN_MODE_NONE = "None (core tools only)"
_PLUGIN_MODE_CATEGORY = "By category"
_PLUGIN_MODE_INDIVIDUAL = "Pick individually"

# One-liner per plugin category, shown in the dashboard so "By category" isn't
# just a bag of unexplained names. Source-code analysis itself is NOT a
# category here: the agent reads the target's code automatically whenever the
# target is a repo/local path, regardless of which plugins are enabled below.
_CATEGORY_DESCRIPTIONS: dict[str, str] = {
    "recon": "Attack-surface discovery before testing starts: subdomains, exposed services, OSINT.",
    "web": "Active web-app attacks/discovery on top of the agent's own code reading and browser tool.",
    "cloud": "AWS/Azure/GCP and Kubernetes misconfiguration scanning.",
    "exploit": "Turns a found vulnerability into a proof-of-concept: exploit automation, protocol attacks.",
    "ad": "Active Directory attack-path analysis and enumeration.",
    "traffic": (
        "Network/transport-layer checks the agent can't get from source code alone: "
        "TLS config, HTTP headers, traffic interception."
    ),
    "ai_redteam": (
        "Attacks the target application's own LLM/agent features (prompt injection, RAG "
        "poisoning) — only relevant if the target itself has AI features."
    ),
}

_SCAN_MODE_HELP = (
    "Controls how much time/turns/budget the agent gets — not what gets tested. "
    "The agent's own source-code analysis (reading the target for injection points, "
    "auth bugs, etc.) always runs when the target is a repo/local path, at every scan mode.\n\n"
    "- **quick** — fast CI/CD checks, narrow budget, good for PR gating\n"
    "- **standard** — routine testing, balanced depth and runtime\n"
    "- **deep** — thorough security review (default), most exhaustive"
)

_PLUGIN_MODE_HELP = (
    "Plugins are extra external tools (dalfox, testssl, metasploit, ...) the agent can call "
    "on top of its built-in code reading and dynamic testing — they add capabilities the "
    "agent doesn't have out of the box, they don't replace its own analysis."
)


_SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")


def resolve_run_dir() -> Path:
    """Which ``strix_runs/<name>/`` to show: env var override, else the
    most recently active run (same resolution ``run_record_path`` mtime
    tracking that ``strix.core.paths.latest_run_dir`` already implements)."""
    env_dir = os.environ.get("STRIX_DASHBOARD_RUN_DIR")
    if env_dir:
        return Path(env_dir)

    latest = latest_run_dir()
    if latest is None:
        raise FileNotFoundError(
            "No strix_runs/ found. Run a scan first, or set STRIX_DASHBOARD_RUN_DIR."
        )
    return latest


def load_report_data(run_dir: Path) -> dict[str, Any]:
    """Prefer the full ``report.json`` export (``--report-format json``);
    fall back to the in-progress live-scan summary; ``{}`` if neither
    exists yet."""
    full_report = run_dir / "reports" / "report.json"
    if full_report.exists():
        try:
            return dict(json.loads(full_report.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            pass

    live_summary = run_dir / "reports" / "report_live.json"
    if live_summary.exists():
        try:
            return dict(json.loads(live_summary.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            pass

    return {}


def risk_gauge_value(report: dict[str, Any]) -> float:
    try:
        return float(report.get("risk_score", 0.0))
    except (TypeError, ValueError):
        return 0.0


def severity_counts(report: dict[str, Any]) -> dict[str, int]:
    counts = dict.fromkeys(_SEVERITIES, 0)
    for finding in report.get("findings", []):
        severity = finding.get("severity", "Informational")
        if severity in counts:
            counts[severity] += 1
    return counts


def filter_and_sort_findings(
    findings: list[dict[str, Any]],
    severity: str | None = None,
    category: str | None = None,
    agent: str | None = None,
    sort_by: str = "cvss_score",
) -> list[dict[str, Any]]:
    filtered = findings
    if severity and severity != "All":
        filtered = [f for f in filtered if f.get("severity") == severity]
    if category and category != "All":
        filtered = [f for f in filtered if f.get("category") == category]
    if agent and agent != "All":
        filtered = [f for f in filtered if f.get("discovered_by") == agent]

    def sort_key(finding: dict[str, Any]) -> Any:
        if sort_by == "cvss_score":
            return finding.get("cvss", {}).get("score", 0)
        return finding.get(sort_by, "")

    return sorted(filtered, key=sort_key, reverse=(sort_by == "cvss_score"))


def build_timeline_data(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Gantt-chart-ready rows: one per scan phase."""
    return [
        {
            "phase": phase.get("name", ""),
            "status": phase.get("status", ""),
            "start": phase.get("started_at"),
            "end": phase.get("completed_at"),
        }
        for phase in report.get("phases", [])
    ]


def compliance_summary(report: dict[str, Any]) -> dict[str, float]:
    return dict(report.get("compliance_score", {}))


def agent_status_rows(run_dir: Path) -> list[dict[str, Any]]:
    """Live per-specialist status, from the coordinator's persisted view if
    present — empty for single-agent Claude Code runs, which have no
    multi-agent status to show (see strix.agents.coordinator)."""
    status_path = run_dir / "coordinator_status.json"
    if not status_path.exists():
        return []
    try:
        data = json.loads(status_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return list(data.get("agents", []))


# (relative path under run_dir, button label, MIME type)
_REPORT_DOWNLOAD_FILES: tuple[tuple[str, str, str], ...] = (
    ("reports/report.json", "JSON report", "application/json"),
    ("reports/report.html", "HTML report", "text/html"),
    ("reports/report.pdf", "PDF report", "application/pdf"),
    ("report.md", "Markdown report", "text/markdown"),
)


def render_run_status_banner(st: Any, run_dir: Path) -> None:
    """Surface run.json's terminal status, if any, above the findings.

    Without this a scan that failed before testing anything (crashed sandbox,
    expired OAuth session, ...) renders identically to a clean 0-finding
    pass — the findings list is empty either way. See
    ``strix.backends.claude_code.backend._finalize_run_record``, which is
    what actually writes this status for claude-code-backend runs.
    """
    record = read_run_record(run_dir)
    status = record.get("status")
    if status == "failed":
        error = record.get("error")
        st.error(
            "Scan failed" + (f": {error}" if error else " (see Live Terminal for the log).")
            + " Findings below, if any, are from before the failure — this is not a clean scan."
        )
    elif status == "running":
        st.info("Scan still running — findings so far are partial.")


def render_report_downloads(st: Any, run_dir: Path) -> None:
    available = [
        (run_dir / rel, label, mime)
        for rel, label, mime in _REPORT_DOWNLOAD_FILES
        if (run_dir / rel).exists()
    ]
    if not available:
        return
    st.subheader("Download report")
    cols = st.columns(len(available))
    for col, (path, label, mime) in zip(cols, available, strict=True):
        col.download_button(label, data=path.read_bytes(), file_name=path.name, mime=mime)


def render_run_progress_panel(st: Any, run_dir: Path) -> None:
    """Live percent-complete / phase-checklist panel for the claude-code
    backend's run-history record matching this run_dir, if one exists.
    No-op (nothing rendered) for agent-graph runs or runs predating
    run_history — this is purely additive."""
    if run_history is None:
        return
    record = run_history.find_by_run_dir(run_dir)
    if record is not None:
        render_scan_progress(st, record)


def render_overview_page(st: Any, report: dict[str, Any], run_dir: Path) -> None:
    st.header("Overview")
    render_run_status_banner(st, run_dir)
    render_run_progress_panel(st, run_dir)
    render_report_downloads(st, run_dir)
    counts = severity_counts(report)
    col1, col2, col3 = st.columns(3)
    col1.metric("Critical", counts["Critical"])
    col1.metric("High", counts["High"])
    col2.metric("Medium", counts["Medium"])
    col2.metric("Low", counts["Low"])
    col3.metric("Risk Score", f"{risk_gauge_value(report):.1f}/100")
    col3.metric("Overall Risk", report.get("overall_risk_rating", "Unknown"))

    scores = compliance_summary(report)
    if scores:
        st.subheader("Compliance")
        for framework, score in scores.items():
            st.progress(min(1.0, max(0.0, score / 100)), text=f"{framework}: {score:.0f}%")


def render_findings_page(st: Any, report: dict[str, Any]) -> None:
    st.header("Findings")
    findings = report.get("findings", [])
    if not findings:
        st.info("No findings recorded yet.")
        return

    categories = sorted({f.get("category", "") for f in findings if f.get("category")})
    agents = sorted({f.get("discovered_by", "") for f in findings if f.get("discovered_by")})

    severity = st.selectbox("Severity", ["All", *_SEVERITIES])
    category = st.selectbox("Category", ["All", *categories])
    agent = st.selectbox("Agent", ["All", *agents])
    sort_by = st.selectbox("Sort by", ["cvss_score", "title", "severity"])

    filtered = filter_and_sort_findings(findings, severity, category, agent, sort_by)
    st.write(f"{len(filtered)} finding(s)")
    for finding in filtered:
        score = finding.get("cvss", {}).get("score", 0)
        dot = SEVERITY_DOT.get(finding.get("severity", ""), "⚪")
        title = f"{dot} [{finding.get('severity')}] {finding.get('title')} (CVSS {score})"
        with st.expander(title):
            st.write(finding.get("description", ""))
            st.caption(
                f"Target: {finding.get('target', '')} | "
                f"Found by: {finding.get('discovered_by', '')}"
            )


def render_agents_page(st: Any, run_dir: Path) -> None:
    st.header("Agents")
    rows = agent_status_rows(run_dir)
    if not rows:
        st.info("No multi-agent status available for this run (single-agent scan).")
        return
    for row in rows:
        st.write(f"**{row.get('agent')}** — {row.get('status')}")
        st.caption(row.get("detail", ""))


def render_timeline_page(st: Any, report: dict[str, Any]) -> None:
    st.header("Timeline")
    rows = build_timeline_data(report)
    if not rows:
        st.info("No phase data available yet.")
        return
    for row in rows:
        st.write(f"**{row['phase']}** — {row['status']} ({row['start']} → {row['end']})")


def render_status_banner(st: Any) -> None:
    """What's currently being done, at a glance — shown above every page,
    not just the report-viewing ones, so it's visible even before any scan
    has ever finished."""
    active = list_active_scans()
    if not active:
        st.caption("No scans currently running.")
        return
    for status in active:
        elapsed = time.time() - status.started_at
        label = f"{status.target} ({status.run_name})"
        if status.engagement:
            label += f" via {status.engagement}"
        st.info(f"🟢 Running: {label} — {elapsed:.0f}s elapsed")


def grouped_plugin_names() -> dict[str, list[str]]:
    """All available plugins, grouped by category, in a stable display order.

    Empty categories are omitted rather than shown as empty groups.
    """
    if not PluginRegistry.all():
        PluginRegistry.discover()
    groups: dict[str, list[str]] = {}
    for category in _PLUGIN_CATEGORY_ORDER:
        names = sorted(PluginRegistry.by_category(category).keys())
        if names:
            groups[category] = names
    return groups


def render_plugin_picker(st: Any) -> tuple[list[str] | None, list[str] | None]:
    """Maps directly onto the two plugin-selection flags the CLI already has
    (--plugins / --plugin-category) — same two mechanisms, just discoverable
    instead of requiring you to already know 19 plugin names across 7
    categories. Returns (plugins, plugin_categories); at most one is non-empty."""
    groups = grouped_plugin_names()
    mode = st.radio(
        "Plugins",
        [_PLUGIN_MODE_NONE, _PLUGIN_MODE_CATEGORY, _PLUGIN_MODE_INDIVIDUAL],
        key="new_scan_plugin_mode",
        horizontal=True,
        help=_PLUGIN_MODE_HELP,
    )

    if mode == _PLUGIN_MODE_NONE:
        st.caption("Core sandbox tools only (nmap, httpx, sqlmap, ...) — no extra plugins.")
        return None, None

    if mode == _PLUGIN_MODE_CATEGORY:
        with st.expander("What does each category do?"):
            for cat in groups:
                st.caption(f"**{cat}** — {_CATEGORY_DESCRIPTIONS.get(cat, '')}")
        categories = st.multiselect(
            "Categories",
            list(groups.keys()),
            key="new_scan_plugin_categories",
            format_func=lambda c: f"{c} ({len(groups.get(c, []))})",
        )
        for cat in categories:
            names = groups.get(cat, [])
            st.caption(
                f"**{cat}** — {_CATEGORY_DESCRIPTIONS.get(cat, '')} "
                f"[{', '.join(names)}]"
            )
        return None, (categories or None)

    options = [f"{cat}: {name}" for cat, names in groups.items() for name in names]
    selected = st.multiselect("Select plugins", options, key="new_scan_plugins_individual")
    plugin_names = [opt.split(": ", 1)[1] for opt in selected]
    return (plugin_names or None), None


_BACKEND_OPTIONS = ["claude-code", "codex", "local-llm"]
_BACKEND_HELP = (
    "Which agent drives the pentest. claude-code/codex are native CLIs, authenticated via "
    "their own login on this server (`claude login` / `codex login`) — no LLM API key "
    "needed. local-llm runs fully offline against a self-hosted model (Ollama/llama.cpp/"
    "vLLM/TabbyAPI) — no login, no API key, no cloud egress."
)


def render_backend_selector(st: Any, *, key_prefix: str) -> str:
    return str(
        st.selectbox(
            "Backend", _BACKEND_OPTIONS, key=f"{key_prefix}_backend", help=_BACKEND_HELP
        )
    )


def render_local_llm_fields(st: Any, *, key_prefix: str) -> dict[str, Any]:
    """Host/port/engine/auth/model fields for --backend local-llm, plus an
    Auto-Detect button. Discovery itself is synchronous plain HTTP/subprocess
    (see strix.backends.local_llm.discovery) — no sandbox needed — so it runs
    directly in this Streamlit process instead of as a background scan."""
    from strix.backends.local_llm import model_registry
    from strix.backends.local_llm.discovery import run_discovery
    from strix.backends.local_llm.vram_calculator import format_mb
    from strix.backends.local_llm.worker_config import WorkerConfig

    st.caption(
        "Leave Host as `localhost` to use this server's own GPU/services, or point it at "
        "a remote worker (e.g. a home PC's GPU reached over Tailscale) — see "
        "local_llm.workers in ~/.strix/config.yaml for a persistent version of this."
    )
    col1, col2, col3 = st.columns(3)
    host = col1.text_input("Host", value="localhost", key=f"{key_prefix}_llm_host")
    port = col2.text_input("Port", value="11434", key=f"{key_prefix}_llm_port")
    engine = col3.selectbox(
        "Engine", ["ollama", "llamacpp", "vllm", "tabbyapi"], key=f"{key_prefix}_llm_engine"
    )
    auth = st.text_input(
        "Auth token (optional)", value="", type="password", key=f"{key_prefix}_llm_auth"
    )

    result_key = f"{key_prefix}_llm_discovery"
    if st.button("Auto-Detect Models", key=f"{key_prefix}_llm_autodetect"):
        try:
            port_int = int(port or "11434")
        except ValueError:
            st.error(f"Port must be a number, got {port!r}.")
            port_int = None
        if port_int is not None:
            is_local = host.strip() in ("", "localhost", "127.0.0.1")
            workers = (
                None
                if is_local
                else [
                    WorkerConfig(
                        name="dashboard", host=host.strip(), port=port_int,
                        type=engine, auth=auth or None,
                    )
                ]
            )
            with st.spinner("Discovering GPUs, services, and models..."):
                st.session_state[result_key] = run_discovery(workers=workers)

    model = st.text_input(
        "Model (leave blank to auto-select the largest that fits)",
        value="",
        key=f"{key_prefix}_llm_model",
    )

    report = st.session_state.get(result_key)
    if report is not None:
        gpu = report.gpu
        if gpu.has_gpu:
            st.caption(
                f"GPU: {format_mb(gpu.total_vram_mb)} total, "
                f"{format_mb(gpu.usable_vram_mb)} usable (via {gpu.source})"
            )
        candidates = model_registry.all_candidates(report)
        if candidates:
            rows = [
                {
                    "Model": c.model.name,
                    "Est. VRAM": format_mb(c.estimated_vram_mb) if c.estimated_vram_mb else "?",
                    "Fits": "✅" if c.fits else "❌",
                    "Loaded": "✅" if c.model.loaded else "",
                    "Source": c.model.source,
                    "Strix Pick": "⭐" if c.is_recommended else "",
                }
                for c in sorted(candidates, key=lambda c: c.estimated_vram_mb)
            ]
            st.dataframe(rows, hide_index=True, width="stretch")
        else:
            st.caption("No models found on that host/port.")

    return {
        "local_llm_model": model.strip(),
        "remote_host": "" if host.strip() in ("", "localhost", "127.0.0.1") else host.strip(),
        "remote_port": int(port) if port.strip().isdigit() else 11434,
        "remote_type": engine,
        "remote_auth": auth,
    }


def render_new_scan_page(st: Any) -> str | None:
    """Target + plugin + engagement picker that launches a scan as a
    background process. Returns the launched run_name (so main() can jump
    straight to the Live Terminal page for it), or None if nothing was
    launched."""
    st.header("New Scan")
    target = st.text_input("Target (URL, domain, or IP)", key="new_scan_target")
    scan_mode = st.selectbox(
        "Scan mode",
        ["quick", "standard", "deep"],
        key="new_scan_mode",
        help=_SCAN_MODE_HELP,
    )
    backend = render_backend_selector(st, key_prefix="new_scan")
    local_llm_fields = (
        render_local_llm_fields(st, key_prefix="new_scan") if backend == "local-llm" else {}
    )

    plugins, plugin_categories = render_plugin_picker(st)

    engagements = load_engagements()
    engagement_options = ["(none)"] + [e.name for e in engagements]
    engagement = st.selectbox("Engagement / tunnel", engagement_options, key="new_scan_engagement")
    if not engagements:
        st.caption(
            "No engagements configured yet — the scan will use whatever network this "
            "server can already reach. Add one to route through a WireGuard tunnel."
        )

    workspace_mount = st.text_input(
        "Working directory (optional)",
        key="new_scan_workspace_mount",
        help=(
            "Local directory on this server (reachable through the tunnel above, if one "
            "is selected) to mount into the sandbox as the agent's working directory — "
            "e.g. a whitebox checkout matching the target. It is not itself an authorized "
            "target; say what to do with it via a custom instruction."
        ),
    )
    if workspace_mount.strip() and not Path(workspace_mount.strip()).expanduser().is_dir():
        st.caption(":red[Not a directory on this server.]")

    if st.button("Start Scan", type="primary", disabled=not target.strip()):
        try:
            result = launch_scan(
                target=target.strip(),
                scan_mode=scan_mode,
                engagement="" if engagement == "(none)" else engagement,
                plugins=plugins,
                plugin_categories=plugin_categories,
                backend=backend,
                workspace_mount=workspace_mount.strip(),
                **local_llm_fields,
            )
        except ValueError as exc:
            st.error(str(exc))
            return None
        st.success(f"Started {result.run_name} (PID {result.pid})")
        return result.run_name
    return None


def render_smart_scan_page(st: Any) -> str | None:
    """'Plan Scan' — a discovery-driven scan: launches ``--plan``, which runs
    auto-discovery, then (non-interactively, using its own sensible
    defaults) proposes and starts a plugin plan server-side. Discovery
    findings and the chosen plan print to the same live log the Live
    Terminal page already tails, so they're visible as the scan starts.

    This is the non-interactive counterpart to the CLI's interactive
    ``--plan`` Q&A — Streamlit's per-click rerun model doesn't map cleanly
    onto that live back-and-forth without a much larger, purpose-built
    wizard/checkpointing rework. If you want to steer specific answers
    (test credentials, out-of-scope paths, ...), run `strix --plan` from a
    terminal on this server instead, where the interactive prompts work.
    """
    st.header("Smart Scan")
    st.caption(
        "Auto-discovers the target (ports, subdomains, tech stack, TLS, APIs, ...), then "
        "picks plugins and scan depth from what it finds — no manual plugin selection needed."
    )
    target = st.text_input("Target (URL, domain, or IP)", key="smart_scan_target")
    backend = render_backend_selector(st, key_prefix="smart_scan")
    local_llm_fields = (
        render_local_llm_fields(st, key_prefix="smart_scan") if backend == "local-llm" else {}
    )

    engagements = load_engagements()
    engagement_options = ["(none)"] + [e.name for e in engagements]
    engagement = st.selectbox(
        "Engagement / tunnel", engagement_options, key="smart_scan_engagement"
    )

    if st.button("Start Smart Scan", type="primary", disabled=not target.strip()):
        try:
            result = launch_scan(
                target=target.strip(),
                scan_mode="deep",  # the planner overrides this from its own scope Qs anyway
                engagement="" if engagement == "(none)" else engagement,
                backend=backend,
                plan=True,
                **local_llm_fields,
            )
        except ValueError as exc:
            st.error(str(exc))
            return None
        st.success(f"Started {result.run_name} (PID {result.pid}) — watch discovery run below.")
        return result.run_name
    return None


def render_live_terminal_page(st: Any, preselect_run: str | None = None) -> None:
    st.header("Live Terminal")
    active = list_active_scans()
    run_names = sorted({s.run_name for s in active})
    if preselect_run and preselect_run not in run_names:
        run_names.insert(0, preselect_run)
    if not run_names:
        st.info("No scan running. Launch one from 'New Scan'.")
        return

    default_index = run_names.index(preselect_run) if preselect_run in run_names else 0
    run_name = st.selectbox("Run", run_names, index=default_index, key="live_terminal_run")

    status = get_status(run_name)
    if status is not None:
        elapsed = time.time() - status.started_at
        col1, col2, col3, col4, col5 = st.columns(5)
        col1.metric("Target", status.target)
        col2.metric("Backend", status.backend)
        col3.metric("Status", "Running" if status.running else "Finished")
        col4.metric("Elapsed", f"{elapsed:.0f}s")
        col5.metric("PID", status.pid)
        if status.plugins:
            st.caption(f"Plugins: {', '.join(status.plugins)}")
        elif status.plugin_categories:
            st.caption(f"Plugin categories: {', '.join(status.plugin_categories)}")
        if status.running and st.button("Stop Scan"):
            stop_scan(run_name)
            st.rerun()
        render_run_progress_panel(st, run_dir_for(run_name))

    st.code(tail_log(run_name) or "(no output yet)", language="log")

    if status is not None and status.running:
        time.sleep(2)
        st.rerun()


def main() -> None:
    import streamlit as st

    st.set_page_config(page_title="Strix Dashboard", layout="wide", page_icon="🛰️")
    inject_theme(st)
    render_banner(st, subtitle="claude-code / codex / local-llm backend")
    render_status_banner(st)

    page = st.sidebar.radio(
        "Page",
        [
            "New Scan", "Smart Scan", "Live Terminal", "Overview", "Findings", "Agents",
            "Timeline", "Retest",
        ],
    )

    if page == "New Scan":
        launched_run = render_new_scan_page(st)
        if launched_run:
            st.session_state["dashboard_watch_run"] = launched_run
            st.rerun()
        return
    if page == "Smart Scan":
        launched_run = render_smart_scan_page(st)
        if launched_run:
            st.session_state["dashboard_watch_run"] = launched_run
            st.rerun()
        return
    if page == "Live Terminal":
        render_live_terminal_page(st, st.session_state.get("dashboard_watch_run"))
        return

    try:
        run_dir = resolve_run_dir()
    except FileNotFoundError as exc:
        st.error(str(exc))
        return

    report = load_report_data(run_dir)
    if not report:
        st.warning(f"No report data found yet in {run_dir}")
        return

    if page == "Overview":
        render_overview_page(st, report, run_dir)
    elif page == "Findings":
        render_findings_page(st, report)
    elif page == "Agents":
        render_agents_page(st, run_dir)
    elif page == "Timeline":
        render_timeline_page(st, report)
    elif page == "Retest":
        container_id = st.sidebar.text_input("Sandbox container ID (for retest)", value="")
        render_retest_page(st, report, run_dir, container_id or None)


if __name__ == "__main__":
    main()
