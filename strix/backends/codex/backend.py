"""Codex backend — orchestrator.

Starts the same Docker sandbox the agent-graph/claude-code backends use (via
``strix.runtime.session_manager``, so bind mounts / Caido bootstrap / all
existing sandbox plumbing is shared, not reimplemented), then launches the
``codex`` CLI *inside that sandbox container* (via ``docker exec``, as the
container's existing non-root ``pentester`` user) as the pentesting agent
itself instead of driving an LLM API directly.

Mirrors ``strix.backends.claude_code.backend`` almost exactly — see that
module's docstring for the rationale behind running as ``pentester`` inside
the container rather than as a host subprocess, and for why the MCP server
is exposed over Streamable HTTP on the docker bridge gateway instead of a
stdio subprocess. The MCP bridge, system prompt builder, markdown report
writer, and run-history store are all reused as-is from that package — none
of them are Claude-specific.

No OPENAI_API_KEY / STRIX_LLM is used anywhere in this module — Codex
relies entirely on the host's own ``codex`` CLI OAuth session (``codex
login``), copied (via ``docker cp``, never bind-mounted live) into the
container for the duration of the scan.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import secrets
import shutil
import socket
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from strix.backends.claude_code import run_history
from strix.backends.claude_code.mcp_bridge import build_asgi_app, build_server, resolve_tools
from strix.backends.claude_code.prompts import build_system_prompt
from strix.backends.claude_code.reporting import ReportManager, salvage_incomplete_report
from strix.config import load_settings
from strix.core.paths import run_dir_for
from strix.plugins.registry import PluginRegistry
from strix.report.writer import read_run_record, write_run_record
from strix.reporting.collector import ReportCollector
from strix.reporting.generators.html_generator import HTMLReportGenerator
from strix.reporting.generators.json_generator import JSONReportGenerator
from strix.reporting.generators.pdf_generator import PDFReportGenerator
from strix.runtime import session_manager


if TYPE_CHECKING:
    import argparse
    from collections.abc import Callable

    from strix.reporting.models import PentestReport

logger = logging.getLogger(__name__)

_MCP_SERVER_NAME = "strix-pentest"
_DERIVED_IMAGE = "strix-sandbox-codex:local"
_CONTAINER_HOME = "/home/pentester"
_MCP_TOKEN_ENV = "STRIX_MCP_TOKEN"  # noqa: S105  # nosec B105 - env var name, not a secret
# Resolved once so the subprocess.run() calls below pass an absolute path
# instead of a bare "docker" (existence is already checked at scan start).
_DOCKER = shutil.which("docker") or "docker"


def resolve_sandbox_image() -> str:
    image = load_settings().runtime.image
    if not image:
        raise RuntimeError("strix_image is not configured. Set it in ~/.strix/cli-config.json.")
    return image


def _repo_root() -> Path:
    # strix/backends/codex/backend.py -> strix/backends -> strix -> repo root
    return Path(__file__).resolve().parents[3]


def ensure_codex_image(console: Console, base_image: str) -> str:
    """Build (if missing) a derived sandbox image with the ``codex`` CLI baked in.

    Never mutates the shared image the agent-graph/claude-code backends use —
    this is a separately tagged local image, built from
    ``containers/Dockerfile.codex``.
    """
    check = subprocess.run(  # noqa: S603
        [_DOCKER, "image", "inspect", _DERIVED_IMAGE], capture_output=True, check=False
    )
    if check.returncode == 0:
        return _DERIVED_IMAGE

    console.print(
        f"[dim]Building derived sandbox image with codex CLI baked in "
        f"({_DERIVED_IMAGE}, first run only)...[/]"
    )
    dockerfile = _repo_root() / "containers" / "Dockerfile.codex"
    build = subprocess.run(  # noqa: S603
        [
            _DOCKER, "build",
            "-f", str(dockerfile),
            "--build-arg", f"BASE_IMAGE={base_image}",
            "-t", _DERIVED_IMAGE,
            str(dockerfile.parent),
        ],
        check=False,
    )
    if build.returncode != 0:
        raise RuntimeError(
            f"Failed to build {_DERIVED_IMAGE} from {dockerfile}. "
            "See docker build output above."
        )
    return _DERIVED_IMAGE


def _resolve_enabled_plugins(args: argparse.Namespace) -> list[str] | None:
    """Resolve --plugins/--plugin-category/--traffic-audit/--tls-only into one
    de-duplicated, order-preserving plugin name list (or None if none requested)."""
    if not PluginRegistry.all():
        PluginRegistry.discover()

    enabled: list[str] = []

    plugins_arg = getattr(args, "plugins", None)
    if plugins_arg:
        enabled += [p.strip() for p in plugins_arg.split(",") if p.strip()]

    category_arg = getattr(args, "plugin_category", None)
    if category_arg:
        for cat in category_arg.split(","):
            enabled += list(PluginRegistry.by_category(cat.strip()).keys())

    if getattr(args, "traffic_audit", False):
        enabled += [
            "testssl", "sslyze", "securityheaders", "dns_exfil", "mitmproxy", "network_ingress",
        ]

    if getattr(args, "tls_only", False):
        enabled += ["testssl", "sslyze"]

    if not enabled:
        return None

    seen: set[str] = set()
    deduped = [p for p in enabled if not (p in seen or seen.add(p))]  # type: ignore[func-returns-value]
    unknown = [p for p in deduped if PluginRegistry.get(p) is None]
    if unknown:
        raise RuntimeError(
            f"Unknown plugin(s): {', '.join(unknown)}. "
            "Run `strix --list-plugins` to see available plugins."
        )
    return deduped


class _ReportGenerator(Protocol):
    def generate(self, report: PentestReport, output_path: str) -> str: ...


_REPORT_FORMAT_ALL = ("html", "pdf", "json")
_REPORT_GENERATORS: dict[str, Callable[[], _ReportGenerator]] = {
    "html": HTMLReportGenerator,
    "pdf": PDFReportGenerator,
    "json": JSONReportGenerator,
}
_COMPLIANCE_FRAMEWORKS_ALL = ("SOC2", "ISO27001")


def _resolve_report_formats(args: argparse.Namespace) -> list[str] | None:
    """Resolve --report-format into a concrete list of formats, or None if not requested.

    None (the default) means no ReportCollector is created at all — the
    markdown report behaves exactly as before --report-format existed.
    """
    fmt = getattr(args, "report_format", None)
    if not fmt:
        return None
    return list(_REPORT_FORMAT_ALL) if fmt == "all" else [fmt]


def _resolve_compliance_frameworks(args: argparse.Namespace) -> list[str]:
    frameworks = getattr(args, "compliance", None)
    return list(frameworks) if frameworks else list(_COMPLIANCE_FRAMEWORKS_ALL)


def _generate_reports(
    console: Console, report: PentestReport, formats: list[str], out_dir: Path
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    for fmt in formats:
        generator_cls = _REPORT_GENERATORS.get(fmt)
        if generator_cls is None:
            continue
        path = generator_cls().generate(report, str(out_dir / f"report.{fmt}"))
        console.print(f"[dim]{fmt.upper()} Report: {path}[/]")


def _plugins_image_tag(enabled_plugins: list[str]) -> str:
    digest = hashlib.sha256(",".join(sorted(enabled_plugins)).encode()).hexdigest()[:12]
    return f"strix-sandbox-codex-plugins:{digest}"


def _ensure_plugins_image(console: Console, base_image: str, enabled_plugins: list[str]) -> str:
    """Build (if missing) an image layering the given plugins' tools on top of
    the codex derived image. Tagged by a hash of the plugin set so a changed
    plugin registry (new/removed plugin) invalidates the cache, while an
    unchanged registry always resolves to the same tag and reuses the
    already-built image instead of rebuilding.
    """
    tag = _plugins_image_tag(enabled_plugins)
    check = subprocess.run(  # noqa: S603
        [_DOCKER, "image", "inspect", tag], capture_output=True, check=False
    )
    if check.returncode == 0:
        return tag

    console.print(
        f"[dim]Building plugins image for [{', '.join(enabled_plugins)}] "
        f"({tag}, first run with this combination only)...[/]"
    )
    dockerfile_content = PluginRegistry.get_dockerfile(enabled_plugins, base_image=base_image)
    dockerfile_path = _repo_root() / "containers" / f"Dockerfile.plugins-{tag.split(':')[-1]}"
    dockerfile_path.write_text(dockerfile_content)
    try:
        build = subprocess.run(  # noqa: S603
            [_DOCKER, "build", "-f", str(dockerfile_path), "-t", tag, str(dockerfile_path.parent)],
            check=False,
        )
        if build.returncode != 0:
            raise RuntimeError(
                f"Failed to build plugins image {tag}. See docker build output above."
            )
    finally:
        dockerfile_path.unlink(missing_ok=True)
    return tag


def _docker_bridge_gateway() -> str:
    """Host address reachable from containers on the default bridge network.

    Deliberately NOT 0.0.0.0 — that would also be reachable from the public
    internet on a VPS with no firewall in front of arbitrary ports. The
    bridge gateway address is only reachable from the host and from
    containers on that bridge network.
    """
    try:
        out = subprocess.run(  # noqa: S603
            [
                _DOCKER, "network", "inspect", "bridge",
                "--format", "{{(index .IPAM.Config 0).Gateway}}",
            ],
            capture_output=True, text=True, check=True,
        )
        gateway = out.stdout.strip()
        if gateway:
            return gateway
    except Exception:  # noqa: BLE001
        logger.warning("Could not resolve docker bridge gateway; falling back to 172.17.0.1")
    return "172.17.0.1"


def _find_free_port(host: str) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


async def _wait_for_mcp_reachable(
    container_id: str, mcp_host: str, mcp_port: int, *, timeout: float = 15.0
) -> None:
    """Poll the MCP endpoint from *inside* the sandbox container until it is
    actually reachable over the docker bridge network.

    ``uv_server.started`` only proves the ASGI app is bound and accepting on
    the host side. Right after a container is created, the bridge network's
    NAT/iptables rules can take a beat to settle, so the container's own view
    of ``mcp_host`` can refuse/timeout for the first second or two even
    though the server is already up. Codex's MCP client (rmcp) gives up
    after a handful of fast retries and reports the tools as unavailable
    instead of ever reaching a working server — this probe absorbs that
    settle time up front instead of relying on the CLI's own retry budget
    being long enough.

    Uses ``asyncio.create_subprocess_exec`` (not the blocking
    ``subprocess.run`` the other ``_docker_*`` helpers use) so this loop
    yields back to the event loop between attempts — the uvicorn server we're
    probing runs on that same loop and needs it free to actually answer.
    """
    url = f"http://{mcp_host}:{mcp_port}/mcp"
    loop = asyncio.get_event_loop()
    deadline = loop.time() + timeout
    last_error = "timed out waiting for the sandbox container to become reachable"
    while loop.time() < deadline:
        proc = await asyncio.create_subprocess_exec(
            _DOCKER, "exec", container_id,
            "curl", "-s", "-o", "/dev/null", "--max-time", "2", url,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
        _, stderr = await proc.communicate()
        if proc.returncode == 0:
            return
        last_error = stderr.decode(errors="replace").strip() or f"curl exit {proc.returncode}"
        await asyncio.sleep(0.3)
    raise RuntimeError(f"MCP endpoint {url} never became reachable from the sandbox: {last_error}")


def _docker_cp(src: str, dst: str) -> None:
    subprocess.run([_DOCKER, "cp", src, dst], check=True, capture_output=True)  # noqa: S603


def _docker_exec_root(container_id: str, *cmd: str) -> None:
    subprocess.run(  # noqa: S603
        [_DOCKER, "exec", "-u", "root", container_id, *cmd], check=True, capture_output=True
    )


def _check_oom_killed(container_id: str) -> str | None:
    """Best-effort: turn a bare exit-137 into an actionable message by asking
    the container's own cgroup whether it was the one that got OOM-killed
    (vs. some other SIGKILL source, e.g. an out-of-band container.kill()).
    Must run before session_manager.cleanup() removes the container."""
    result = subprocess.run(  # noqa: S603
        [_DOCKER, "inspect", "--format", "{{.State.OOMKilled}}", container_id],
        capture_output=True,
        check=False,
        text=True,
    )
    if result.returncode != 0:
        return None
    if result.stdout.strip() == "true":
        return (
            "Sandbox container ran out of memory (OOMKilled) and was killed. "
            "Set STRIX_SANDBOX_MEM_LIMIT to cap sandbox memory, or free up host RAM."
        )
    return None


def _stage_codex_credentials(container_id: str) -> None:
    """Copy the host's codex CLI OAuth session into the container as ``pentester``.

    Copied, not bind-mounted: the container is ephemeral and destroyed at the
    end of the scan, so a copy decouples the in-container credential from the
    live host file instead of exposing it for the container's whole lifetime.
    The credential file is an opaque secret here — never read/logged, only moved.
    """
    host_auth = Path.home() / ".codex" / "auth.json"
    if not host_auth.exists():
        raise RuntimeError(
            "Codex CLI is not authenticated on this host (missing ~/.codex/auth.json). "
            "Run `codex login` first."
        )

    _docker_exec_root(container_id, "mkdir", "-p", f"{_CONTAINER_HOME}/.codex")
    _docker_cp(str(host_auth), f"{container_id}:{_CONTAINER_HOME}/.codex/auth.json")
    host_config = Path.home() / ".codex" / "config.toml"
    if host_config.exists():
        _docker_cp(str(host_config), f"{container_id}:{_CONTAINER_HOME}/.codex/config.toml")
    _docker_exec_root(
        container_id, "chown", "-R", "pentester:pentester", f"{_CONTAINER_HOME}/.codex"
    )
    _docker_exec_root(container_id, "chmod", "600", f"{_CONTAINER_HOME}/.codex/auth.json")


def _build_initial_prompt(targets_info: list[dict[str, Any]], scan_mode: str) -> str:
    has_local = any(t.get("type") in ("local_code", "repository") for t in targets_info)
    if has_local:
        return (
            "START THE WHITEBOX SECURITY ASSESSMENT NOW. First use file_list to enumerate the "
            "ENTIRE codebase under /workspace, then file_view every relevant source file before "
            "testing. Do NOT just run generic scanners blind — understand the code first. "
            f"Scan mode: {scan_mode}."
        )
    return (
        "START THE SECURITY ASSESSMENT NOW. Execute all phases automatically: reconnaissance, "
        "vulnerability testing, and reporting. Do NOT wait for user input. BEGIN IMMEDIATELY. "
        f"Scan mode: {scan_mode}."
    )


def _print_panel(console: Console, title: str, body: str, style: str = "#22c55e") -> None:
    console.print()
    console.print(
        Panel(
            Text(body),
            title=f"[bold white]{title}",
            title_align="left",
            border_style=style,
            padding=(1, 2),
        )
    )
    console.print()


def _finalize_run_record(run_dir: Path, *, status: str, error: str | None = None) -> None:
    """Stamp run.json with a terminal status once the scan is over.

    The codex backend has no ReportState/telemetry (see the module
    docstring) — nothing else ever marks a run finished. Without this, a
    dashboard-launched scan stays ``"status": "running"`` forever even after
    the process has exited, and a scan that failed before testing anything
    (e.g. an expired OAuth session) renders identically to a clean 0-finding
    pass — there's nothing to tell them apart.
    """
    record = read_run_record(run_dir)
    if not record:
        return
    record["status"] = status
    record["end_time"] = datetime.now(UTC).isoformat()
    if error:
        record["error"] = error
    else:
        record.pop("error", None)
    write_run_record(run_dir, record)


async def run_codex_scan(args: argparse.Namespace) -> int:
    console = Console()
    run_dir = run_dir_for(args.run_name)
    run_dir.mkdir(parents=True, exist_ok=True)

    if not shutil.which("docker"):
        _print_panel(
            console, "DOCKER NOT FOUND", "Docker is required to run the sandbox.", style="red"
        )
        _finalize_run_record(
            run_dir, status="failed", error="Docker is required to run the sandbox."
        )
        return 1

    report_path = (run_dir / "report.md").resolve()
    returncode = 1
    scan_error: str | None = None
    history_record: run_history.RunRecord | None = None
    try:
        targets_info = getattr(args, "targets_info", []) or []
        local_sources = getattr(args, "local_sources", []) or []
        scan_mode = getattr(args, "scan_mode", "deep")
        target_display = (
            ", ".join(t.get("original", "?") for t in targets_info) or "(workspace only)"
        )

        enabled_plugins = _resolve_enabled_plugins(args)

        history_record = run_history.create_run(
            target=target_display,
            scan_mode=scan_mode,
            backend="codex",
            plugins=enabled_plugins or [],
            run_dir=str(run_dir.resolve()),
            instruction=getattr(args, "instruction", None),
            retest_of=getattr(args, "retest_of_run_id", None),
        )

        report_formats = _resolve_report_formats(args)
        collector = (
            ReportCollector(
                run_dir / "reports",
                target=", ".join(t.get("original", "?") for t in targets_info),
                in_scope=[t.get("original", "") for t in targets_info],
            )
            if report_formats
            else None
        )
        report = ReportManager(
            report_path,
            collector,
            history_record,
            backend_label="Strix Codex",
            default_discovered_by="codex",
        )
        report.set_scan_config(
            {
                "run_id": history_record.run_id,
                "scan_mode": scan_mode,
                "targets": [t.get("original", "?") for t in targets_info],
                "plugins": enabled_plugins or [],
                "backend": "codex",
            }
        )

        _print_panel(
            console,
            "STRIX",
            f"Codex backend — penetration test starting\n\nTargets: "
            f"{target_display}\n"
            f"Report: {report_path}\n"
            f"Run ID: {history_record.run_id}",
        )

        base_image = resolve_sandbox_image()
        image = ensure_codex_image(console, base_image)
        if enabled_plugins:
            # Always build/reuse the image containing *every* registered plugin's
            # tools, not just this scan's subset. A scan-specific subset image
            # would need rebuilding the first time any new combination of
            # plugins is selected; building everything once means the image is
            # built exactly once, ever, and every future scan (any plugin mix)
            # reuses it straight from the docker cache. The MCP tools actually
            # exposed to the agent are still scoped to `enabled_plugins` below
            # (see resolve_tools) — this only affects what's installed in the image.
            image = _ensure_plugins_image(console, image, sorted(PluginRegistry.all().keys()))

        console.print(
            "[dim]Starting sandbox container (this reuses the normal Strix runtime)...[/]"
        )
        bundle = await session_manager.create_or_reuse(
            args.run_name,
            image=image,
            local_sources=local_sources,
        )
        session = bundle["session"]
        caido_client = bundle.get("caido_client")

        # Everything from here on must run inside try/finally: the sandbox
        # container now exists, and session_manager.cleanup() is the only thing
        # that tears it down. A raise before this point (e.g. create_or_reuse
        # itself failing) never created a container, so nothing to clean up yet.
        server_task: asyncio.Task[None] | None = None
        uv_server: uvicorn.Server | None = None
        try:
            # ``session`` is the SDK's public wrapper; the docker container id lives
            # on its inner Docker-specific session (same access pattern strix.runtime's
            # own docker_client.py already uses for out-of-band container kills).
            container_id = getattr(getattr(session._inner, "state", None), "container_id", None)
            if not container_id:
                raise RuntimeError("Could not resolve the sandbox container id")

            mcp_host = _docker_bridge_gateway()
            mcp_port = _find_free_port(mcp_host)
            token = secrets.token_urlsafe(32)

            mcp_server = build_server(session, caido_client, report, enabled_plugins)
            asgi_app = build_asgi_app(mcp_server, token)
            uv_config = uvicorn.Config(
                app=asgi_app, host=mcp_host, port=mcp_port, log_level="warning", lifespan="on"
            )
            uv_server = uvicorn.Server(uv_config)
            server_task = asyncio.create_task(uv_server.serve())
            for _ in range(100):
                if uv_server.started:
                    break
                await asyncio.sleep(0.1)
            else:
                raise RuntimeError("MCP HTTP server failed to start")

            console.print("[dim]Staging codex CLI credentials into the sandbox...[/]")
            _stage_codex_credentials(container_id)

            console.print("[dim]Waiting for the sandbox to reach the MCP tool server...[/]")
            await _wait_for_mcp_reachable(container_id, mcp_host, mcp_port)

            mcp_url = f"http://{mcp_host}:{mcp_port}/mcp"

            system_prompt = build_system_prompt(
                targets_info,
                scan_mode=scan_mode,
                instruction=getattr(args, "instruction", None),
                report_file=str(report_path),
                enabled_plugins=enabled_plugins,
                agent_name="Codex",
            )
            initial_prompt = _build_initial_prompt(targets_info, scan_mode)
            # Unlike claude's --allowedTools, codex has no per-tool allow-list flag —
            # the MCP server above only ever lists the tools resolve_tools() scoped to
            # enabled_plugins, so that's the full set codex can see regardless.
            tool_names, _tools = resolve_tools(enabled_plugins)
            del tool_names

            codex_args = [
                "docker", "exec",
                "-u", "pentester",
                "-e", f"{_MCP_TOKEN_ENV}={token}",
                "-i", container_id,
                "codex", "exec",
                "-C", "/workspace",
                "--skip-git-repo-check",
                "--dangerously-bypass-approvals-and-sandbox",
                "-c", f'mcp_servers.{_MCP_SERVER_NAME}.url="{mcp_url}"',
                "-c", f'mcp_servers.{_MCP_SERVER_NAME}.bearer_token_env_var="{_MCP_TOKEN_ENV}"',
                "--color", "never",
                f"{system_prompt}\n\n{initial_prompt}",
            ]

            console.print("[dim]Launching Codex CLI inside the sandbox as `pentester`...[/]\n")
            # Piped (not inherited) so codex's own top-level messages — most
            # importantly a hard failure like an expired OAuth session, which
            # exits non-zero without raising a Python exception — stream to
            # the console/dashboard log live instead of vanishing, and so the
            # last line is available below to record *why* a failed scan
            # failed instead of just that it did.
            #
            # stdin is explicitly closed (not inherited): the prompt is already
            # passed as an argument above, but `codex exec` also appends
            # whatever it reads from a piped stdin to the prompt, and blocks
            # waiting for EOF if stdin is a pipe that never closes (e.g. a
            # dashboard-launched background process). Closing it makes `-i`
            # (needed so `docker exec` forwards a stdin at all) resolve to an
            # immediate EOF instead of a hang.
            proc = await asyncio.create_subprocess_exec(
                *codex_args,
                env=os.environ.copy(),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            tail_lines: list[str] = []
            assert proc.stdout is not None
            async for raw_line in proc.stdout:
                line = raw_line.decode(errors="replace").rstrip("\n")
                console.print(line)
                if line.strip():
                    tail_lines.append(line.strip())
                    tail_lines = tail_lines[-20:]
            returncode = await proc.wait()
            if returncode != 0:
                scan_error = (
                    tail_lines[-1] if tail_lines else f"Codex CLI exited with code {returncode}"
                )
                if returncode == 137:
                    oom_note = _check_oom_killed(container_id)
                    if oom_note:
                        scan_error = oom_note
            salvage_incomplete_report(report, history_record, "\n".join(tail_lines))
        finally:
            if uv_server is not None:
                uv_server.should_exit = True
            if server_task is not None:
                try:
                    await asyncio.wait_for(server_task, timeout=10)
                except Exception:  # noqa: BLE001
                    server_task.cancel()
            if collector is not None and report_formats is not None:
                try:
                    pentest_report = report.finalize_collector()
                    if pentest_report is not None:
                        compliance = _resolve_compliance_frameworks(args)
                        pentest_report.compliance_score = {
                            k: v
                            for k, v in pentest_report.compliance_score.items()
                            if k in compliance
                        }
                        retest_of = getattr(args, "retest_of_run_id", None)
                        if retest_of and history_record is not None:
                            baseline = run_history.load(retest_of)
                            if baseline is not None:
                                comparison = run_history.compare_findings(
                                    baseline.findings_detail, history_record.findings_detail
                                )
                                comparison["baseline_run_id"] = baseline.run_id
                                pentest_report.retest_comparison = comparison
                        _generate_reports(
                            console, pentest_report, report_formats, run_dir / "reports"
                        )
                except Exception:
                    logger.exception("Report export failed for %s", args.run_name)
            try:
                await session_manager.cleanup(args.run_name)
            except Exception:
                logger.exception("Sandbox cleanup failed for %s", args.run_name)
    except Exception as exc:
        scan_error = str(exc) or exc.__class__.__name__
        logger.exception("Codex scan failed for %s", args.run_name)
        _print_panel(console, "SCAN FAILED", scan_error, style="red")
        returncode = 1
    else:
        style = "#22c55e" if returncode == 0 else "#eab308"
        _print_panel(
            console,
            "Penetration test finished" if returncode == 0 else "Codex CLI exited non-zero",
            f"Report: {report_path}",
            style=style,
        )
    finally:
        finish_scan_called = bool(history_record and history_record.finish_scan_called)
        status, exit_reason = run_history.classify_exit_reason(
            returncode, scan_error or "", finish_scan_called=finish_scan_called
        )
        _finalize_run_record(
            run_dir,
            status=status,
            error=scan_error or (None if status == "completed" else exit_reason),
        )
        if history_record is not None:
            history_record.finish(
                status=status, exit_reason=exit_reason, report_path=str(report_path)
            )
            retest_of = getattr(args, "retest_of_run_id", None)
            if retest_of:
                baseline = run_history.load(retest_of)
                if baseline is not None:
                    comparison = run_history.compare_findings(
                        baseline.findings_detail, history_record.findings_detail
                    )
                    run_history.print_retest_summary(console, baseline, history_record, comparison)

    return returncode
