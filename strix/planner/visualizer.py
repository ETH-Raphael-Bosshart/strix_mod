"""Phase 4: render the scan plan for user confirmation."""

from __future__ import annotations

from typing import TYPE_CHECKING

from strix.plugins.registry import PluginRegistry


if TYPE_CHECKING:
    from strix.plugins.base import BasePlugin

    from .discovery import DiscoveryResult
    from .scope_clarification import ScopeDecision

_SEPARATOR = "=" * 60

# (low, high) minutes per plugin category — rough, feeds the total estimate only.
_TIME_ESTIMATES = {
    "recon": (5, 15),
    "traffic": (3, 10),
    "web": (15, 45),
    "cloud": (10, 30),
    "ad": (10, 30),
    "exploit": (15, 60),
}

# No backend here is metered per-token: claude-code/codex ride the operator's
# existing CLI subscription, local-llm runs on hardware already paid for.
# None of them is "no cost" in the sense of "don't think about capacity" —
# just never a per-scan $ line item, which is the thing worth saying plainly
# instead of defaulting to Claude-specific wording that's simply wrong for
# the other two.
_COST_LINE_BY_BACKEND = {
    "claude-code": "  Cost: covered by your Claude CLI subscription — no metered API usage.",
    "codex": "  Cost: covered by your Codex CLI subscription — no metered API usage.",
    "local-llm": "  Cost: none (self-hosted) — runs on your own GPU/hardware.",
}
_DEFAULT_COST_LINE = "  Cost: no metered API usage for this backend."


def format_scan_plan(
    result: DiscoveryResult,
    scope: ScopeDecision,
    selected_plugins: list[str],
    *,
    backend: str = "claude-code",
) -> str:
    """Format the scan plan for display, grouped by phase with time estimates."""
    PluginRegistry.discover()
    categories: dict[str, list[BasePlugin]] = {}
    for name in selected_plugins:
        plugin = PluginRegistry.get(name)
        if plugin is not None:
            categories.setdefault(plugin.category, []).append(plugin)

    lines = [
        _SEPARATOR,
        "  STRIX SCAN PLAN",
        _SEPARATOR,
        f"  Target(s): {', '.join(result.targets) or '(none)'}",
        f"  Plugins:   {len(selected_plugins)}",
        _SEPARATOR,
    ]

    total_min = total_max = 0
    for cat, plugins in categories.items():
        low, high = _TIME_ESTIMATES.get(cat, (5, 15))
        total_min += low
        total_max += high
        lines.append(f"\n  Phase: {cat.upper()} ({low}-{high} min)")
        for p in plugins:
            tool_names = ", ".join(t.name for t in p.register_tools())
            lines.append(f"    [{p.name}] {tool_names}")

    lines.append(f"\n{_SEPARATOR}")
    lines.append(f"  Estimated total time: {total_min}-{total_max} min")
    lines.append(_COST_LINE_BY_BACKEND.get(backend, _DEFAULT_COST_LINE))

    if scope.test_exploits:
        lines.append("\n  WARNING: active exploits enabled — ensure written authorization.")

    lines.append(_SEPARATOR)
    return "\n".join(lines)
