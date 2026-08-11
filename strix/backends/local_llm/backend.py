"""LocalLLM backend — orchestrator.

Runs the pentesting agent against a self-hosted model (Ollama, llama.cpp,
vLLM, or TabbyAPI) instead of a cloud LLM API or a coding CLI's own
subscription. Fully offline: no ANTHROPIC_API_KEY/OPENAI_API_KEY/STRIX_LLM,
and no network egress beyond whatever the already-local inference service
itself needs (none, for a genuinely local one).

Unlike ``claude_code``/``codex``, there is no separate agent CLI to shell
out to — this module *is* the agent loop. Phase 0 (see :mod:`discovery`,
:mod:`vram_calculator`, :mod:`model_registry`) finds the host's GPU(s),
already-running inference services, and installed models, then picks the
largest one that fits the available VRAM. From there this module drives the
model directly over HTTP through a :mod:`connectors` instance, dispatching
whatever tool calls it makes against the same sandbox session
infrastructure (and the same tool implementations, via
``strix.backends.claude_code.mcp_bridge``) the other native backends use —
just without the MCP-over-HTTP bridge or a CLI subprocess in between, since
there's no separate process here to bridge into.

Models that don't support native tool-calling still get every tool
described in the system prompt (see ``prompts.build_system_prompt``); the
OpenAI-compatible connector (:mod:`connectors.llamacpp`) additionally
scans plain-text replies for an embedded JSON tool call as a fallback. When
even that comes up empty, the loop nudges the model to keep going with the
tools it has rather than silently stalling — a minimal ReAct-style loop
rather than a fully scripted state machine.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from rich.console import Console
from rich.prompt import Confirm

from strix.backends._shared import (
    finalize_run_record,
    generate_reports,
    print_panel,
    resolve_compliance_frameworks,
    resolve_enabled_plugins,
    resolve_report_formats,
)
from strix.backends.claude_code import run_history
from strix.backends.claude_code.backend import resolve_sandbox_image
from strix.backends.claude_code.mcp_bridge import (
    dispatch_plugin_tool,
    dispatch_sandbox_tool,
    resolve_tools,
    tool_call_summary,
    tools_as_openai_functions,
)
from strix.backends.claude_code.prompts import build_system_prompt
from strix.backends.claude_code.reporting import ReportManager
from strix.backends.local_llm import model_registry
from strix.backends.local_llm.connectors import ConnectorError, connector_for
from strix.backends.local_llm.discovery import (
    DiscoveredModel,
    DiscoveryReport,
    ServiceInfo,
    run_discovery,
)
from strix.backends.local_llm.vram_calculator import estimate_vram, fits_in, format_mb
from strix.backends.local_llm.worker_config import WorkerConfig
from strix.core.paths import run_dir_for
from strix.plugins.registry import PluginRegistry
from strix.reporting.collector import ReportCollector
from strix.runtime import session_manager


if TYPE_CHECKING:
    import argparse

logger = logging.getLogger(__name__)

_DOCKER = shutil.which("docker") or "docker"
# How many agent turns (one model call + its tool dispatches) a scan may run
# before the loop gives up and reports "incomplete" rather than looping
# forever against a model that never calls finish_scan. Overridable — a
# small model in "quick" mode may want fewer, a 70B "deep" whitebox scan may
# want more.
_DEFAULT_MAX_TURNS = 150


def _repo_root() -> Path:
    # strix/backends/local_llm/backend.py -> strix/backends -> strix -> repo root
    return Path(__file__).resolve().parents[3]


def _plugins_image_tag(enabled_plugins: list[str]) -> str:
    digest = hashlib.sha256(",".join(sorted(enabled_plugins)).encode()).hexdigest()[:12]
    return f"strix-sandbox-local-llm-plugins:{digest}"


def _ensure_plugins_image(console: Console, base_image: str, enabled_plugins: list[str]) -> str:
    """Build (if missing) an image layering every registered plugin's tools
    on top of the *plain* Strix sandbox image — local-llm needs no derived
    CLI image the way claude-code/codex do (nothing runs inside the
    container but the sandboxed tools themselves), so this layers directly
    on ``base_image`` instead of a claude/codex-flavored one."""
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


def _infer_variant(targets_info: list[dict[str, Any]]) -> model_registry.ContextVariant:
    """The one auto-detectable "special model" context from the recommendation
    table: a whitebox/code-review scan prefers that VRAM class's Coder
    variant. The Reasoning/exploit-chaining variant has no equally
    unambiguous automatic signal, so it stays --model-only, per the table's
    own "explicit user wish OR recognized context" wording."""
    has_local = any(t.get("type") in ("local_code", "repository") for t in targets_info)
    return "coder" if has_local else "default"


def _worker_from_args(args: argparse.Namespace) -> list[WorkerConfig] | None:
    """A ``--remote-host`` quick-setup worker, if given — overrides
    ``~/.strix/config.yaml`` entirely rather than adding to it, so a one-off
    ``--remote-host`` on the command line always means exactly that one
    worker. Returns ``None`` (meaning: fall back to the config file) when
    ``--remote-host`` wasn't passed."""
    host = getattr(args, "remote_host", None)
    if not host:
        return None
    return [
        WorkerConfig(
            name="cli-remote",
            host=host,
            port=int(getattr(args, "remote_port", 11434) or 11434),
            type=getattr(args, "remote_type", "ollama") or "ollama",
            auth=getattr(args, "remote_auth", None),
        )
    ]


def _require_secure_or_confirmed(
    console: Console, args: argparse.Namespace, service: ServiceInfo
) -> None:
    """A non-localhost worker with no bearer token is one open port away from
    anyone on that network path sending it prompts. Never send a scan to one
    silently — require an explicit interactive confirmation, or an equally
    explicit non-interactive opt-in via an env var, before using it. Raises
    :class:`NoUsableServiceError` when neither is given."""
    if not service.insecure or os.environ.get("STRIX_LOCAL_LLM_ALLOW_INSECURE_REMOTE") == "1":
        return
    non_interactive = bool(getattr(args, "non_interactive", False)) or not sys.stdin.isatty()
    warning = (
        f"'{service.worker_name or service.base_url}' ({service.base_url}) is a remote "
        "worker with no auth token configured. Anyone who can reach that address on the "
        "network can send it prompts. Recommended: put it behind Tailscale/WireGuard, or "
        "set an `auth` token in ~/.strix/config.yaml (or --remote-auth)."
    )
    if non_interactive:
        console.print(f"[red]{warning}[/]")
        console.print(
            "[red]Refusing to use it non-interactively. Set "
            "STRIX_LOCAL_LLM_ALLOW_INSECURE_REMOTE=1 to override.[/]"
        )
        raise NoUsableServiceError(f"Declined insecure remote worker {service.base_url!r}.")
    console.print(f"[yellow]{warning}[/]")
    if not Confirm.ask("Use it anyway for this scan?", default=False):
        raise NoUsableServiceError(f"Declined insecure remote worker {service.base_url!r}.")


def _find_model_by_name(report: DiscoveryReport, name: str) -> DiscoveredModel | None:
    needle = name.strip().lower()
    for model in report.all_models:
        if model.name.strip().lower() == needle:
            return model
    # fall back to a substring match if there's exactly one candidate —
    # lets `--model qwen` work when only one qwen-family model is installed.
    substring_matches = [m for m in report.all_models if needle in m.name.strip().lower()]
    if len(substring_matches) == 1:
        return substring_matches[0]
    return None


class NoUsableServiceError(RuntimeError):
    pass


def _resolve_explicit_model(
    report: DiscoveryReport, model_name: str
) -> DiscoveredModel:
    model = _find_model_by_name(report, model_name)
    if model is None:
        available = sorted({m.name for m in report.all_models}) or ["(none discovered)"]
        raise model_registry.NoSuitableModelError(
            f"Model '{model_name}' not found among discovered models. Available: "
            f"{', '.join(available)}"
        )
    if model.base_url is None:
        raise NoUsableServiceError(
            f"'{model.name}' was found on disk (source={model.source}) but no running "
            "inference service is currently serving it. Load it first — e.g. `ollama create` "
            "from it, or point llama.cpp/vLLM/TabbyAPI at the file — then retry."
        )
    usable = report.gpu.usable_vram_mb
    if not fits_in(model, usable):
        estimate = estimate_vram(model)
        raise model_registry.NoSuitableModelError(
            f"'{model.name}' needs ~{format_mb(estimate.estimated_mb)} of VRAM, but only "
            f"{format_mb(usable)} is usable on this GPU. Pick a smaller model or a smaller "
            "quantization — see `strix --list-local-models` for what fits, or the Strix VRAM "
            "recommendation table for a suggested downgrade path."
        )
    return model


def _resolve_serving_service(report: DiscoveryReport, model: DiscoveredModel) -> ServiceInfo:
    service = next((s for s in report.services if s.healthy and model in s.models), None)
    if service is None:
        raise NoUsableServiceError(f"could not resolve which service is serving {model.name!r}")
    return service


async def _dispatch_tool_call(
    name: str,
    arguments: dict[str, Any],
    *,
    session: Any,
    caido_client: Any,
    report: ReportManager,
    tool_names: tuple[str, ...],
) -> str:
    """Mirrors ``mcp_bridge.build_server``'s ``call_tool`` dispatch, minus
    the MCP ``TextContent`` wrapping — there is no MCP transport here, tool
    results go straight back into the chat message history as plain text."""
    if name == "write_report":
        return report.write(arguments)
    if name == "read_report":
        return report.read()
    if name == "create_vulnerability_report":
        return report.create_vulnerability(arguments)
    if name == "finish_scan":
        return report.finish(arguments)

    try:
        if name in tool_names:
            result = await dispatch_sandbox_tool(name, arguments, session, caido_client)
        else:
            result = await dispatch_plugin_tool(name, arguments, session)
    except Exception as exc:
        logger.exception("Sandbox tool %s failed", name)
        return f"Error: {exc}"

    if "error" in result:
        summary = tool_call_summary(name, arguments)
        report.record_tool_call(name, summary, result["error"], arguments)
        return f"Error: {result['error']}"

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
    return text or "(empty)"


def _print_discovery_summary(console: Console, report: DiscoveryReport) -> None:
    gpu = report.gpu
    if gpu.has_gpu:
        gpu_line = (
            f"GPU(s): {gpu.gpu_count} detected via {gpu.source} — "
            f"{format_mb(gpu.total_vram_mb)} total, {format_mb(gpu.free_vram_mb)} free, "
            f"{format_mb(gpu.usable_vram_mb)} usable"
        )
    else:
        gpu_line = "GPU(s): none detected"
    console.print(f"[dim]{gpu_line}[/]")
    for service in report.services:
        status = f"{len(service.models)} model(s)" if service.healthy else "not running"
        console.print(f"[dim]  {service.name:10s} {service.base_url:35s} {status}[/]")
    if report.file_models:
        console.print(f"[dim]  + {len(report.file_models)} bare .gguf file(s) on disk[/]")


async def run_local_llm_scan(args: argparse.Namespace) -> int:
    console = Console()
    run_dir = run_dir_for(args.run_name)
    run_dir.mkdir(parents=True, exist_ok=True)

    if not shutil.which("docker"):
        print_panel(
            console, "DOCKER NOT FOUND", "Docker is required to run the sandbox.", style="red"
        )
        finalize_run_record(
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

        enabled_plugins = resolve_enabled_plugins(args)

        history_record = run_history.create_run(
            target=target_display,
            scan_mode=scan_mode,
            backend="local-llm",
            plugins=enabled_plugins or [],
            run_dir=str(run_dir.resolve()),
            instruction=getattr(args, "instruction", None),
            retest_of=getattr(args, "retest_of_run_id", None),
        )

        report_formats = resolve_report_formats(args)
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
            backend_label="Strix LocalLLM",
            default_discovered_by="local-llm",
        )

        print_panel(
            console,
            "STRIX",
            f"LocalLLM backend — offline penetration test starting\n\nTargets: "
            f"{target_display}\nReport: {report_path}\nRun ID: {history_record.run_id}",
        )

        console.print("[dim]Discovering GPUs, inference services, and models...[/]")
        discovery = run_discovery(workers=_worker_from_args(args))
        _print_discovery_summary(console, discovery)

        model_override = getattr(args, "local_llm_model", None)
        if model_override:
            model = _resolve_explicit_model(discovery, model_override)
            console.print(f"[dim]Using requested model: {model.name}[/]")
        else:
            recommendation = model_registry.recommend_model(
                discovery, scan_mode=scan_mode, variant=_infer_variant(targets_info)
            )
            model = recommendation.model
            console.print(f"[bold]Auto-selected model:[/] {model.name} — {recommendation.reason}")

        service = _resolve_serving_service(discovery, model)
        _require_secure_or_confirmed(console, args, service)
        connector = connector_for(service.name, service.base_url, model.name, auth=service.auth)

        where = f"{service.name}@{service.worker_name}" if service.worker_name else service.name
        console.print(f"[dim]Loading {model.name} via {where}...[/]")

        def _progress(msg: str) -> None:
            console.print(f"[dim]{msg}[/]")

        try:
            await connector.load_model(progress_cb=_progress)
        except ConnectorError as exc:
            console.print(f"[dim]{model.name} isn't ready on {where} ({exc}); trying to pull...[/]")
            await connector.pull_model(progress_cb=_progress)
            await connector.load_model(progress_cb=_progress)

        report.set_scan_config(
            {
                "run_id": history_record.run_id,
                "scan_mode": scan_mode,
                "targets": [t.get("original", "?") for t in targets_info],
                "plugins": enabled_plugins or [],
                "backend": "local-llm",
                "model": model.name,
                "engine": service.name,
            }
        )

        base_image = resolve_sandbox_image()
        image = base_image
        if enabled_plugins:
            image = _ensure_plugins_image(console, base_image, sorted(PluginRegistry.all().keys()))

        console.print(
            "[dim]Starting sandbox container (this reuses the normal Strix runtime)...[/]"
        )
        bundle = await session_manager.create_or_reuse(
            args.run_name, image=image, local_sources=local_sources
        )
        session = bundle["session"]
        caido_client = bundle.get("caido_client")

        try:
            tool_names, tools = resolve_tools(enabled_plugins)
            openai_tools = tools_as_openai_functions(tools)

            system_prompt = build_system_prompt(
                targets_info,
                scan_mode=scan_mode,
                instruction=getattr(args, "instruction", None),
                report_file=str(report_path),
                enabled_plugins=enabled_plugins,
                agent_name=f"a locally-hosted {model.name} model (via {service.name})",
            )
            initial_prompt = _build_initial_prompt(targets_info, scan_mode)
            messages: list[dict[str, Any]] = [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": initial_prompt},
            ]

            console.print(f"[dim]Launching agent loop against {model.name}...[/]\n")
            finished = False
            for _turn in range(_DEFAULT_MAX_TURNS):
                try:
                    resp = await connector.chat(messages, tools=openai_tools, temperature=0.2)
                except ConnectorError as exc:
                    scan_error = str(exc)
                    break

                if resp.content:
                    console.print(resp.content)

                if not resp.tool_calls:
                    messages.append({"role": "assistant", "content": resp.content})
                    if _looks_finished(resp.content):
                        finished = True
                        break
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                "Continue the assessment using the available tools. Call "
                                "finish_scan only once the assessment is completely done."
                            ),
                        }
                    )
                    continue

                messages.append(
                    {
                        "role": "assistant",
                        "content": resp.content,
                        "tool_calls": [
                            {
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": json.dumps(tc.arguments),
                                },
                            }
                            for tc in resp.tool_calls
                        ],
                    }
                )
                for tc in resp.tool_calls:
                    result_text = await _dispatch_tool_call(
                        tc.name,
                        tc.arguments,
                        session=session,
                        caido_client=caido_client,
                        report=report,
                        tool_names=tool_names,
                    )
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.id,
                            "name": tc.name,
                            "content": result_text,
                        }
                    )
                    if tc.name == "finish_scan":
                        finished = True
                if finished:
                    break
            else:
                scan_error = (
                    f"Reached the {_DEFAULT_MAX_TURNS}-turn limit without the model calling "
                    "finish_scan — report reflects whatever was documented so far."
                )

            returncode = 0 if finished else 1
        finally:
            if collector is not None and report_formats is not None:
                try:
                    pentest_report = report.finalize_collector()
                    if pentest_report is not None:
                        compliance = resolve_compliance_frameworks(args)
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
                        generate_reports(
                            console, pentest_report, report_formats, run_dir / "reports"
                        )
                except Exception:
                    logger.exception("Report export failed for %s", args.run_name)
            try:
                await session_manager.cleanup(args.run_name)
            except Exception:
                logger.exception("Sandbox cleanup failed for %s", args.run_name)
    except (model_registry.NoSuitableModelError, NoUsableServiceError) as exc:
        scan_error = str(exc)
        print_panel(console, "NO SUITABLE MODEL", scan_error, style="red")
        returncode = 1
    except Exception as exc:
        scan_error = str(exc) or exc.__class__.__name__
        logger.exception("LocalLLM scan failed for %s", args.run_name)
        print_panel(console, "SCAN FAILED", scan_error, style="red")
        returncode = 1
    else:
        style = "#22c55e" if returncode == 0 else "#eab308"
        print_panel(
            console,
            "Penetration test finished" if returncode == 0 else "Scan ended without finish_scan",
            f"Report: {report_path}",
            style=style,
        )
    finally:
        finalize_run_record(
            run_dir, status="completed" if returncode == 0 else "failed", error=scan_error
        )
        if history_record is not None:
            status, exit_reason = run_history.classify_exit_reason(returncode, scan_error or "")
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


def _looks_finished(content: str) -> bool:
    """A model that never learns to call finish_scan but clearly signals
    it's done in plain text (some small/quantized models are inconsistent
    tool-callers) shouldn't burn the rest of the turn budget getting nudged
    in circles. Conservative on purpose — false positives end a scan early,
    false negatives just cost a few more nudged turns."""
    lowered = content.strip().lower()
    if not lowered:
        return False
    markers = (
        "assessment is complete", "scan is complete", "penetration test is complete",
        "i have completed the assessment", "finishing the assessment",
    )
    return any(marker in lowered for marker in markers)
