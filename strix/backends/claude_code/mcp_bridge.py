"""MCP server bridging the in-container ``claude`` CLI to the Strix sandbox.

``claude`` now runs *inside* the sandbox container (as the non-root
``pentester`` user, via ``docker exec`` — see ``backend.py``), not as a host
subprocess, so it can no longer share this process's Python objects (the
sandbox ``session``/``caido_client`` are in-process ``agents`` SDK objects)
through a spawned MCP "command" entry the way a stdio server would. Instead
this module builds a low-level MCP ``Server`` that dispatches tool calls
directly against ``session``/``caido_client`` in-process, and
``build_asgi_app`` exposes it over Streamable HTTP so the in-container
``claude`` process can reach it across the docker bridge network
(``http://172.17.0.1:<port>/mcp``, bearer-token protected).
"""

from __future__ import annotations

import json
import logging
import shlex
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any

from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.types import TextContent, Tool
from starlette.applications import Starlette
from starlette.responses import Response
from starlette.routing import Mount

from strix.plugins.registry import PluginRegistry


if TYPE_CHECKING:
    from starlette.types import ASGIApp, Receive, Scope, Send

    from .reporting import ReportManager

logger = logging.getLogger(__name__)

# Must stay in sync with the ``mcp__strix-pentest__<name>`` entries backend.py
# passes to ``claude --allowedTools``.
TOOL_NAMES = (
    "terminal_execute",
    "file_view",
    "file_list",
    "proxy_list_requests",
    "proxy_view_request",
    "create_vulnerability_report",
    "write_report",
    "read_report",
    "finish_scan",
)

_SANDBOX_TOOLS: list[Tool] = [
    Tool(
        name="terminal_execute",
        description=(
            "Execute a shell command inside the Kali sandbox container (nmap, sqlmap, ffuf, "
            "nuclei, curl, python3, agent-browser, git, ...). Runs in a fresh non-interactive "
            "shell each call."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "command": {"type": "string"},
                "timeout": {"type": "integer", "default": 300},
            },
            "required": ["command"],
        },
    ),
    Tool(
        name="file_view",
        description="Read a file under /workspace in the sandbox, optionally a line range.",
        inputSchema={
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "view_range": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "minItems": 2,
                    "maxItems": 2,
                },
            },
            "required": ["path"],
        },
    ),
    Tool(
        name="file_list",
        description="List files under a directory in the sandbox.",
        inputSchema={
            "type": "object",
            "properties": {
                "path": {"type": "string", "default": "/workspace"},
                "recursive": {"type": "boolean", "default": False},
            },
        },
    ),
    Tool(
        name="proxy_list_requests",
        description=(
            "List HTTP(S) requests captured by the sandbox's transparent proxy "
            "(every request made by curl/agent-browser/sqlmap/etc. inside the container)."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "Substring filter on request host"},
                "method": {"type": "string", "description": "Exact HTTP method filter"},
                "limit": {"type": "integer", "default": 50},
            },
        },
    ),
    Tool(
        name="proxy_view_request",
        description="View the full raw request for a proxy-captured request id.",
        inputSchema={
            "type": "object",
            "properties": {"request_id": {"type": "string"}},
            "required": ["request_id"],
        },
    ),
]

_REPORT_TOOLS: list[Tool] = [
    Tool(
        name="create_vulnerability_report",
        description=(
            "Document a confirmed vulnerability with CVSS 3.1 scoring. Required for every finding. "
            "Also feeds the SOC2/ISO27001 compliance-mapped report when --report-format/"
            "--compliance were requested."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "description": {"type": "string"},
                "impact": {"type": "string"},
                "target": {"type": "string"},
                "technical_analysis": {"type": "string"},
                "poc_description": {"type": "string"},
                "poc_script_code": {"type": "string"},
                "remediation_steps": {"type": "string"},
                "attack_vector": {"type": "string", "enum": ["N", "A", "L", "P"]},
                "attack_complexity": {"type": "string", "enum": ["L", "H"]},
                "privileges_required": {"type": "string", "enum": ["N", "L", "H"]},
                "user_interaction": {"type": "string", "enum": ["N", "R"]},
                "scope": {"type": "string", "enum": ["U", "C"]},
                "confidentiality": {"type": "string", "enum": ["N", "L", "H"]},
                "integrity": {"type": "string", "enum": ["N", "L", "H"]},
                "availability": {"type": "string", "enum": ["N", "L", "H"]},
                "endpoint": {"type": "string"},
                "method": {"type": "string"},
                "category": {
                    "type": "string",
                    "description": (
                        "Vulnerability class, e.g. 'SQL Injection', 'XSS', 'IDOR'. "
                        "Drives SOC2/ISO27001 control mapping."
                    ),
                },
                "cwe_id": {"type": "string", "description": "e.g. 'CWE-89'."},
                "cve_id": {
                    "type": "string",
                    "description": "e.g. 'CVE-2024-12345', if applicable.",
                },
                "discovered_by": {
                    "type": "string",
                    "description": (
                        "Name of the plugin/tool that surfaced this finding, e.g. 'testssl', "
                        "'dalfox', 'manual-testing'. Defaults to 'claude'."
                    ),
                },
            },
            "required": [
                "title", "description", "impact", "target",
                "technical_analysis", "poc_description", "poc_script_code",
                "remediation_steps", "attack_vector", "attack_complexity",
                "privileges_required", "user_interaction", "scope",
                "confidentiality", "integrity", "availability",
            ],
        },
    ),
    Tool(
        name="write_report",
        description="Append markdown notes to the report.",
        inputSchema={
            "type": "object",
            "properties": {
                "content": {"type": "string"},
                "section": {
                    "type": "string",
                    "enum": [
                        "executive_summary", "findings", "reconnaissance",
                        "methodology", "appendix",
                    ],
                },
            },
            "required": ["content"],
        },
    ),
    Tool(
        name="read_report",
        description="Read the current report contents.",
        inputSchema={"type": "object", "properties": {}},
    ),
    Tool(
        name="finish_scan",
        description="Finalize the assessment. Call only when completely done.",
        inputSchema={
            "type": "object",
            "properties": {
                "executive_summary": {"type": "string"},
                "methodology": {"type": "string"},
                "technical_analysis": {"type": "string"},
                "recommendations": {"type": "string"},
            },
            "required": [
                "executive_summary", "methodology", "technical_analysis", "recommendations",
            ],
        },
    ),
]

ALL_TOOLS: list[Tool] = [*_SANDBOX_TOOLS, *_REPORT_TOOLS]


def tool_call_summary(tool: str, args: dict[str, Any]) -> str:
    """One-line human-readable description of a tool call, for the report
    appendix and the run-history "last action" field."""
    if tool == "terminal_execute":
        return str(args.get("command", "")).strip()[:160]
    if tool in ("file_view", "file_list"):
        return f"{tool} {args.get('path', '')}"
    if tool in ("proxy_list_requests", "proxy_view_request"):
        return f"{tool} {args.get('host') or args.get('request_id') or ''}"
    target = args.get("target") or args.get("host") or args.get("url") or ""
    return f"{tool} {target}".strip()


def resolve_tools(enabled_plugins: list[str] | None) -> tuple[tuple[str, ...], list[Tool]]:
    """Return (all tool names, all Tool schemas) for this scan: core tools plus
    whichever plugins were enabled via --plugins/--plugin-category/etc."""
    if not enabled_plugins:
        return TOOL_NAMES, ALL_TOOLS

    if not PluginRegistry.all():
        PluginRegistry.discover()
    plugin_tools = PluginRegistry.get_tools(enabled_plugins)
    plugin_names = tuple(t.name for t in plugin_tools)
    return TOOL_NAMES + plugin_names, [*ALL_TOOLS, *plugin_tools]


def tools_as_openai_functions(tools: list[Tool]) -> list[dict[str, Any]]:
    """The same tool set as OpenAI function-calling schema — for connectors
    that talk to an engine over ``/v1/chat/completions`` (see
    ``strix.backends.local_llm``) instead of an MCP-speaking CLI."""
    return [
        {
            "type": "function",
            "function": {
                "name": tool.name,
                "description": tool.description or "",
                "parameters": tool.inputSchema or {"type": "object", "properties": {}},
            },
        }
        for tool in tools
    ]


async def dispatch_plugin_tool(tool: str, args: dict[str, Any], session: Any) -> dict[str, Any]:
    """Route a plugin-registered tool call through the same session.exec() path
    core sandbox tools use, via the owning plugin's build_command()."""
    plugin = PluginRegistry.owner_of(tool)
    if plugin is None:
        return {"error": f"unknown tool {tool!r}"}

    try:
        command = plugin.build_command(tool, args)
    except NotImplementedError as exc:
        return {"error": str(exc)}

    timeout = float(args.get("timeout") or 300)
    result = await session.exec(command, timeout=timeout, shell=True)
    return {
        "exit_code": result.exit_code,
        "stdout": result.stdout.decode("utf-8", "replace")[:20000],
        "stderr": result.stderr.decode("utf-8", "replace")[:5000],
    }


async def dispatch_sandbox_tool(
    tool: str, args: dict[str, Any], session: Any, caido_client: Any
) -> dict[str, Any]:
    if tool == "terminal_execute":
        command = args.get("command", "")
        timeout = float(args.get("timeout") or 300)
        result = await session.exec(command, timeout=timeout, shell=True)
        return {
            "exit_code": result.exit_code,
            "stdout": result.stdout.decode("utf-8", "replace")[:20000],
            "stderr": result.stderr.decode("utf-8", "replace")[:5000],
        }

    if tool == "file_view":
        path = args.get("path", "")
        view_range = args.get("view_range")
        if view_range and len(view_range) == 2:
            cmd = f"sed -n '{int(view_range[0])},{int(view_range[1])}p' -- {shlex.quote(path)}"
        else:
            cmd = f"cat -- {shlex.quote(path)}"
        result = await session.exec(cmd, timeout=30, shell=True)
        if not result.ok():
            return {"error": result.stderr.decode("utf-8", "replace") or f"exit {result.exit_code}"}
        return {"content": result.stdout.decode("utf-8", "replace")[:50000]}

    if tool == "file_list":
        path = args.get("path") or "/workspace"
        recursive = bool(args.get("recursive", False))
        cmd = (
            f"find {shlex.quote(path)} -maxdepth 8 | head -1000"
            if recursive
            else f"ls -la -- {shlex.quote(path)}"
        )
        result = await session.exec(cmd, timeout=30, shell=True)
        output = (
            result.stdout.decode("utf-8", "replace") or result.stderr.decode("utf-8", "replace")
        )
        return {"content": output[:20000]}

    if tool in ("proxy_list_requests", "proxy_view_request"):
        if caido_client is None:
            return {"error": "proxy not available for this sandbox session"}
        from strix.tools.proxy import caido_api

        if tool == "proxy_list_requests":
            filt_parts = []
            if args.get("host"):
                filt_parts.append(f'req.host.cont:"{args["host"]}"')
            if args.get("method"):
                filt_parts.append(f'req.method.eq:"{args["method"]}"')
            httpql = " AND ".join(filt_parts) or None
            limit = int(args.get("limit") or 50)
            connection = await caido_api.list_requests_with_client(
                caido_client, httpql_filter=httpql, first=limit
            )
            entries = []
            for edge in connection.edges:
                req = edge.node.request
                resp = edge.node.response
                entries.append(
                    {
                        "id": req.id,
                        "host": req.host,
                        "method": req.method,
                        "path": req.path,
                        "status_code": resp.status_code if resp else None,
                    }
                )
            return {"content": json.dumps({"entries": entries}, indent=2, default=str)}

        request_id = args.get("request_id", "")
        result = await caido_api.get_request_with_client(caido_client, request_id, part="request")
        if result is None or result.request.raw is None:
            return {"error": f"request {request_id} not found"}
        return {"content": result.request.raw.decode("utf-8", "replace")[:20000]}

    return {"error": f"unknown tool {tool!r}"}


def build_server(
    session: Any,
    caido_client: Any,
    report: ReportManager,
    enabled_plugins: list[str] | None = None,
) -> Server:
    """Build the low-level MCP server, wired directly to ``session``/``caido_client``.

    Runs in-process in the backend's own event loop (no subprocess, no IPC) —
    ``build_asgi_app`` is what makes it reachable from the container.
    """
    server: Server = Server("strix-claude-code")
    tool_names, tools = resolve_tools(enabled_plugins)

    @server.list_tools()  # type: ignore[no-untyped-call, misc]
    async def list_tools() -> list[Tool]:
        return tools

    @server.call_tool()  # type: ignore[no-untyped-call, misc]
    async def call_tool(name: str, arguments: dict[str, Any]) -> list[TextContent]:
        arguments = arguments or {}

        if name == "write_report":
            return [TextContent(type="text", text=report.write(arguments))]
        if name == "read_report":
            return [TextContent(type="text", text=report.read())]
        if name == "create_vulnerability_report":
            return [TextContent(type="text", text=report.create_vulnerability(arguments))]
        if name == "finish_scan":
            return [TextContent(type="text", text=report.finish(arguments))]

        if name not in tool_names:
            return [TextContent(type="text", text=f"Error: unknown tool {name!r}")]

        try:
            if name in TOOL_NAMES:
                result = await dispatch_sandbox_tool(name, arguments, session, caido_client)
            else:
                result = await dispatch_plugin_tool(name, arguments, session)
        except Exception as exc:
            logger.exception("Sandbox tool %s failed", name)
            return [TextContent(type="text", text=f"Error: {exc}")]

        if "error" in result:
            summary = tool_call_summary(name, arguments)
            report.record_tool_call(name, summary, result["error"], arguments)
            return [TextContent(type="text", text=f"Error: {result['error']}")]

        text = result.get("content")
        if text is None:
            stdout = result.get("stdout", "")
            stderr = result.get("stderr", "")
            exit_code = result.get("exit_code")
            if exit_code is not None:
                text = f"exit_code={exit_code}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        if text is None:
            text = json.dumps(result, indent=2)
        report.record_tool_call(name, tool_call_summary(name, arguments), text or "", arguments)
        return [TextContent(type="text", text=text or "(empty)")]

    return server


def _bearer_auth(inner_app: ASGIApp, token: str) -> ASGIApp:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            headers = dict(scope.get("headers") or [])
            auth = headers.get(b"authorization", b"").decode("latin-1")
            if auth != f"Bearer {token}":
                await Response("Unauthorized", status_code=401)(scope, receive, send)
                return
        await inner_app(scope, receive, send)

    return app


def build_asgi_app(server: Server, token: str) -> Starlette:
    """Expose ``server`` over Streamable HTTP at ``/mcp``, bearer-token protected.

    ``stateless=True`` — every request gets a fresh transport, no session
    tracking needed for our one-shot-per-scan usage.
    """
    http_manager = StreamableHTTPSessionManager(app=server, stateless=True, json_response=True)

    @asynccontextmanager
    async def lifespan(_app: Starlette) -> Any:
        async with http_manager.run():
            yield

    protected = _bearer_auth(http_manager.handle_request, token)
    return Starlette(routes=[Mount("/mcp", app=protected)], lifespan=lifespan)
