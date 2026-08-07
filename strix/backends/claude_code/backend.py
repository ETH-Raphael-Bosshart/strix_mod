"""Claude Code backend — orchestrator.

Starts the same Docker sandbox the agent-graph backend uses (via
``strix.runtime.session_manager``, so bind mounts / Caido bootstrap / all
existing sandbox plumbing is shared, not reimplemented), then launches the
``claude`` CLI *inside that sandbox container* (via ``docker exec``, as the
container's existing non-root ``pentester`` user) as the pentesting agent
itself instead of driving an LLM API directly.

``claude`` refuses ``--dangerously-skip-permissions``/``--permission-mode
bypassPermissions`` when its parent process is root — a deliberate Claude
Code safety guard. Since this VPS runs everything as root, an earlier version
of this backend that launched ``claude`` as a host subprocess hit that guard
immediately. Running it as ``pentester`` inside the already-isolated sandbox
container sidesteps the guard *and* keeps every bypass-permissions action
confined to the container Strix already treats as the blast-radius boundary
— the host is never touched by the agent loop itself.

Because ``claude`` now runs on the other side of the docker boundary from
this process, it can't reach an MCP "command" subprocess the way a host
launch could. Instead this module runs the MCP server (``mcp_bridge.py``)
in-process over Streamable HTTP, bound to the docker0 bridge gateway address
(reachable from the container, not the public internet) with a random
per-scan bearer token, and points the container's ``--mcp-config`` at it.

No ANTHROPIC_API_KEY / STRIX_LLM is used anywhere in this module — Claude
Code relies entirely on the host's own ``claude`` CLI OAuth session, copied
(via ``docker cp``, never bind-mounted live) into the container for the
duration of the scan.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from strix.config import load_settings
from strix.core.paths import run_dir_for
from strix.runtime import session_manager

from .mcp_bridge import TOOL_NAMES, build_asgi_app, build_server
from .prompts import build_system_prompt
from .reporting import ReportManager


if TYPE_CHECKING:
    import argparse

logger = logging.getLogger(__name__)

_MCP_SERVER_NAME = "strix-pentest"
_DERIVED_IMAGE = "strix-sandbox-claude-code:local"
_CONTAINER_HOME = "/home/pentester"


def _resolve_sandbox_image() -> str:
    image = load_settings().runtime.image
    if not image:
        raise RuntimeError("strix_image is not configured. Set it in ~/.strix/cli-config.json.")
    return image


def _repo_root() -> Path:
    # strix/backends/claude_code/backend.py -> strix/backends -> strix -> repo root
    return Path(__file__).resolve().parents[3]


def _ensure_claude_image(console: Console, base_image: str) -> str:
    """Build (if missing) a derived sandbox image with the ``claude`` CLI baked in.

    Never mutates the shared image the agent-graph backend uses — this is a
    separately tagged local image, built from ``containers/Dockerfile.claude-code``.
    """
    check = subprocess.run(
        ["docker", "image", "inspect", _DERIVED_IMAGE], capture_output=True, check=False
    )
    if check.returncode == 0:
        return _DERIVED_IMAGE

    console.print(
        f"[dim]Building derived sandbox image with claude CLI baked in "
        f"({_DERIVED_IMAGE}, first run only)...[/]"
    )
    dockerfile = _repo_root() / "containers" / "Dockerfile.claude-code"
    build = subprocess.run(
        [
            "docker", "build",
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


def _docker_bridge_gateway() -> str:
    """Host address reachable from containers on the default bridge network.

    Deliberately NOT 0.0.0.0 — that would also be reachable from the public
    internet on a VPS with no firewall in front of arbitrary ports. The
    bridge gateway address is only reachable from the host and from
    containers on that bridge network.
    """
    try:
        out = subprocess.run(
            ["docker", "network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}}"],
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


def _docker_cp(src: str, dst: str) -> None:
    subprocess.run(["docker", "cp", src, dst], check=True, capture_output=True)


def _docker_exec_root(container_id: str, *cmd: str) -> None:
    subprocess.run(["docker", "exec", "-u", "root", container_id, *cmd], check=True, capture_output=True)


def _stage_claude_credentials(container_id: str) -> None:
    """Copy the host's claude CLI OAuth session into the container as ``pentester``.

    Copied, not bind-mounted: the container is ephemeral and destroyed at the
    end of the scan, so a copy decouples the in-container credential from the
    live host file instead of exposing it for the container's whole lifetime.
    Both files are opaque secrets here — never read/logged, only moved.
    """
    host_config = Path.home() / ".claude.json"
    host_creds = Path.home() / ".claude" / ".credentials.json"
    if not host_config.exists() or not host_creds.exists():
        raise RuntimeError(
            "Claude CLI is not authenticated on this host (missing ~/.claude.json or "
            "~/.claude/.credentials.json). Run `claude login` first."
        )

    _docker_exec_root(container_id, "mkdir", "-p", f"{_CONTAINER_HOME}/.claude")
    _docker_cp(str(host_config), f"{container_id}:{_CONTAINER_HOME}/.claude.json")
    _docker_cp(str(host_creds), f"{container_id}:{_CONTAINER_HOME}/.claude/.credentials.json")
    _docker_exec_root(
        container_id, "chown", "-R", "pentester:pentester", f"{_CONTAINER_HOME}/.claude.json", f"{_CONTAINER_HOME}/.claude"
    )
    _docker_exec_root(
        container_id, "chmod", "600", f"{_CONTAINER_HOME}/.claude.json", f"{_CONTAINER_HOME}/.claude/.credentials.json"
    )


def _stage_mcp_config(container_id: str, temp_dir: Path, mcp_url: str, token: str) -> str:
    mcp_config = {
        "mcpServers": {
            _MCP_SERVER_NAME: {
                "type": "http",
                "url": mcp_url,
                "headers": {"Authorization": f"Bearer {token}"},
            }
        }
    }
    local_path = temp_dir / "mcp.json"
    local_path.write_text(json.dumps(mcp_config, indent=2))
    container_path = f"{_CONTAINER_HOME}/.mcp-strix.json"
    _docker_cp(str(local_path), f"{container_id}:{container_path}")
    _docker_exec_root(container_id, "chown", "pentester:pentester", container_path)
    return container_path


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
    console.print(Panel(Text(body), title=f"[bold white]{title}", title_align="left", border_style=style, padding=(1, 2)))
    console.print()


async def run_claude_code_scan(args: argparse.Namespace) -> int:
    console = Console()

    if not shutil.which("docker"):
        _print_panel(console, "DOCKER NOT FOUND", "Docker is required to run the sandbox.", style="red")
        return 1

    run_dir = run_dir_for(args.run_name)
    run_dir.mkdir(parents=True, exist_ok=True)
    report_path = (run_dir / "report.md").resolve()
    report = ReportManager(report_path)

    targets_info = getattr(args, "targets_info", []) or []
    local_sources = getattr(args, "local_sources", []) or []
    scan_mode = getattr(args, "scan_mode", "deep")

    _print_panel(
        console,
        "STRIX",
        f"Claude Code backend — penetration test starting\n\nTargets: "
        f"{', '.join(t.get('original', '?') for t in targets_info) or '(workspace only)'}\n"
        f"Report: {report_path}",
    )

    base_image = _resolve_sandbox_image()
    image = _ensure_claude_image(console, base_image)

    console.print("[dim]Starting sandbox container (this reuses the normal Strix runtime)...[/]")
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
    temp_dir = Path(tempfile.mkdtemp(prefix="strix-claude-"))
    returncode = 1
    server_task: asyncio.Task[None] | None = None
    uv_server: uvicorn.Server | None = None
    try:
        # ``session`` is the SDK's public wrapper; the docker container id lives
        # on its inner Docker-specific session (same access pattern strix.runtime's
        # own docker_client.py already uses for out-of-band container kills).
        container_id = getattr(getattr(session._inner, "state", None), "container_id", None)  # noqa: SLF001
        if not container_id:
            raise RuntimeError("Could not resolve the sandbox container id")

        mcp_host = _docker_bridge_gateway()
        mcp_port = _find_free_port(mcp_host)
        token = secrets.token_urlsafe(32)

        mcp_server = build_server(session, caido_client, report)
        asgi_app = build_asgi_app(mcp_server, token)
        uv_config = uvicorn.Config(app=asgi_app, host=mcp_host, port=mcp_port, log_level="warning", lifespan="on")
        uv_server = uvicorn.Server(uv_config)
        server_task = asyncio.create_task(uv_server.serve())
        for _ in range(100):
            if uv_server.started:
                break
            await asyncio.sleep(0.1)
        else:
            raise RuntimeError("MCP HTTP server failed to start")

        console.print("[dim]Staging claude CLI credentials into the sandbox...[/]")
        _stage_claude_credentials(container_id)

        mcp_url = f"http://{mcp_host}:{mcp_port}/mcp"
        container_mcp_path = _stage_mcp_config(container_id, temp_dir, mcp_url, token)

        system_prompt = build_system_prompt(
            targets_info,
            scan_mode=scan_mode,
            instruction=getattr(args, "instruction", None),
            report_file=str(report_path),
        )
        initial_prompt = _build_initial_prompt(targets_info, scan_mode)
        allowed_tools = [f"mcp__{_MCP_SERVER_NAME}__{name}" for name in TOOL_NAMES]

        claude_args = [
            "docker", "exec",
            "-u", "pentester",
            "-e", "CLAUDE_CODE_SKIP_TRUST_DIALOG=1",
            "-i", container_id,
            "claude",
            "--mcp-config", container_mcp_path,
            "--strict-mcp-config",
            "--append-system-prompt", system_prompt,
            "--allowedTools", *allowed_tools,
            "--permission-mode", "bypassPermissions",
            "--dangerously-skip-permissions",
        ]

        non_interactive = bool(getattr(args, "non_interactive", False)) or not sys.stdin.isatty()
        if non_interactive:
            claude_args += ["--print"]
        claude_args += [initial_prompt]

        console.print("[dim]Launching Claude CLI inside the sandbox as `pentester`...[/]\n")
        proc = await asyncio.create_subprocess_exec(*claude_args, env=os.environ.copy())
        returncode = await proc.wait()
    finally:
        if uv_server is not None:
            uv_server.should_exit = True
        if server_task is not None:
            try:
                await asyncio.wait_for(server_task, timeout=10)
            except Exception:  # noqa: BLE001
                server_task.cancel()
        shutil.rmtree(temp_dir, ignore_errors=True)
        try:
            await session_manager.cleanup(args.run_name)
        except Exception:  # noqa: BLE001
            logger.exception("Sandbox cleanup failed for %s", args.run_name)

    style = "#22c55e" if returncode == 0 else "#eab308"
    _print_panel(
        console,
        "Penetration test finished" if returncode == 0 else "Claude CLI exited non-zero",
        f"Report: {report_path}",
        style=style,
    )
    return returncode
