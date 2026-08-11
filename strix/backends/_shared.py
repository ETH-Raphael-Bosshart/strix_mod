"""Genuinely backend-agnostic helpers shared by the native backends
(``claude_code``, ``codex``, ``local_llm``): plugin-flag resolution, report
export, run-record finalization, and console panels.

``claude_code``/``codex`` predate this module and still carry their own
(identical) copies of these functions — left alone to avoid touching
already-shipped, tested code for a pure refactor. ``local_llm`` is new, so it
depends on this module instead of adding a fourth copy.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Protocol

from rich.panel import Panel
from rich.text import Text

from strix.plugins.registry import PluginRegistry
from strix.report.writer import read_run_record, write_run_record
from strix.reporting.generators.html_generator import HTMLReportGenerator
from strix.reporting.generators.json_generator import JSONReportGenerator
from strix.reporting.generators.pdf_generator import PDFReportGenerator


if TYPE_CHECKING:
    import argparse
    from collections.abc import Callable
    from pathlib import Path

    from rich.console import Console

    from strix.reporting.models import PentestReport

logger = logging.getLogger(__name__)

REPORT_FORMAT_ALL = ("html", "pdf", "json")
COMPLIANCE_FRAMEWORKS_ALL = ("SOC2", "ISO27001")


class _ReportGenerator(Protocol):
    def generate(self, report: PentestReport, output_path: str) -> str: ...


_REPORT_GENERATORS: dict[str, Callable[[], _ReportGenerator]] = {
    "html": HTMLReportGenerator,
    "pdf": PDFReportGenerator,
    "json": JSONReportGenerator,
}


def resolve_enabled_plugins(args: argparse.Namespace) -> list[str] | None:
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


def resolve_report_formats(args: argparse.Namespace) -> list[str] | None:
    """Resolve --report-format into a concrete list of formats, or None if not requested."""
    fmt = getattr(args, "report_format", None)
    if not fmt:
        return None
    return list(REPORT_FORMAT_ALL) if fmt == "all" else [fmt]


def resolve_compliance_frameworks(args: argparse.Namespace) -> list[str]:
    frameworks = getattr(args, "compliance", None)
    return list(frameworks) if frameworks else list(COMPLIANCE_FRAMEWORKS_ALL)


def generate_reports(
    console: Console, report: PentestReport, formats: list[str], out_dir: Path
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    for fmt in formats:
        generator_cls = _REPORT_GENERATORS.get(fmt)
        if generator_cls is None:
            continue
        path = generator_cls().generate(report, str(out_dir / f"report.{fmt}"))
        console.print(f"[dim]{fmt.upper()} Report: {path}[/]")


def print_panel(console: Console, title: str, body: str, style: str = "#22c55e") -> None:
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


def finalize_run_record(run_dir: Path, *, status: str, error: str | None = None) -> None:
    """Stamp run.json with a terminal status once the scan is over — the
    native backends have no ReportState/telemetry, so nothing else ever
    marks a run finished."""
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
