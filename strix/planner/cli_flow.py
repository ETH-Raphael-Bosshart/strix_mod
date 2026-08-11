"""Wires --plan into the CLI: discovery -> report -> scope Qs -> plugins -> plan -> scan.

Lives outside ``strix/interface/`` since it only applies to the native
backend paths (``strix/interface/main.py``'s claude-code/codex/local-llm
branch), not the agent-graph TUI/CLI machinery in ``strix/interface/cli.py``.

Backend-agnostic on purpose: discovery only ever runs core sandbox tools
(nmap, curl, openssl, subfinder, ...) that live in the plain base image
regardless of which backend will actually run the scan, so the discovery
sandbox never needs a claude/codex-derived image. It's also thrown away
(not reused) once the plan is confirmed — the backend's own ``run_scan``
creates its own container next, with whichever image (backend-derived,
plugins-layered, or both) that backend actually needs. Reusing the
discovery container instead would silently skip that: sandbox sessions are
cached by run name, so a later ``create_or_reuse`` with a different image
is a no-op once one already exists.
"""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING

from rich.console import Console
from rich.prompt import Confirm, Prompt

from strix.backends.claude_code.backend import resolve_sandbox_image
from strix.runtime import session_manager

from .discovery import AutoDiscovery
from .executor import ScanExecutor
from .plugin_selector import select_plugins
from .report import format_discovery_report
from .scope_clarification import apply_answers, generate_questions
from .visualizer import format_scan_plan


if TYPE_CHECKING:
    import argparse
    from collections.abc import Awaitable, Callable


async def run_plan_flow(
    args: argparse.Namespace,
    run_scan: Callable[[argparse.Namespace], Awaitable[int]],
) -> int:
    """Run auto-discovery, clarify scope, select plugins, show the plan, then scan.

    ``run_scan`` is injected (rather than imported directly) purely to keep
    this module unit-testable without spinning up a real sandbox/backend.
    """
    console = Console()
    non_interactive = bool(getattr(args, "non_interactive", False)) or not sys.stdin.isatty()
    backend = getattr(args, "backend", "claude-code")

    image = resolve_sandbox_image()
    console.print("[dim]Starting a sandbox for discovery (torn down once the plan is set)...[/]")
    bundle = await session_manager.create_or_reuse(
        args.run_name, image=image, local_sources=getattr(args, "local_sources", []) or []
    )
    session = bundle["session"]

    console.print("[dim]Running auto-discovery (typically 2-5 min)...[/]")
    discovery = AutoDiscovery(session)
    result = await discovery.run(getattr(args, "targets_info", []) or [])
    # markup=False: the report is plain preformatted text, and plugin names in
    # brackets (e.g. "[testssl]") would otherwise be swallowed as Rich markup.
    console.print(format_discovery_report(result), markup=False)

    questions = generate_questions(result)
    answers: dict[str, str] = {}
    for q in questions:
        if non_interactive:
            answers[q["id"]] = q["default"]
            continue
        prompt_text = q["question"]
        if q.get("context"):
            prompt_text += f"\n[dim]{q['context']}[/]"
        if q.get("free_text"):
            answers[q["id"]] = Prompt.ask(prompt_text, default=q["default"])
        else:
            answers[q["id"]] = Prompt.ask(prompt_text, choices=q["options"], default=q["default"])
    scope = apply_answers(questions, answers)

    plugins = select_plugins(result, scope)
    console.print(format_scan_plan(result, scope, plugins, backend=backend), markup=False)

    proceed = True if non_interactive else Confirm.ask("Proceed with this scan?", default=True)
    # The discovery container's job ends here either way — a fresh one (with
    # the right backend/plugins image) is what actually runs the scan below.
    console.print("[dim]Tearing down the discovery sandbox...[/]")
    await session_manager.cleanup(args.run_name)
    if not proceed:
        console.print("[yellow]Scan cancelled.[/]")
        return 1

    ScanExecutor(result, scope, plugins).apply_to_args(args)
    return await run_scan(args)
