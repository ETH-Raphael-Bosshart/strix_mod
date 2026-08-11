"""Cross-run persistent history, shared by the Claude Code and Codex backends.

Powers ``strix --runs``, ``--continue``/``--continue-last``, and ``--retest``.
Stored under ``~/.strix/runs/<run_id>.json`` — one small JSON file per run,
independent of that run's own ``./strix_runs/<run_name>/`` working directory
(which callers are free to prune or reuse), so run history survives cleanup
and is available even when no ``--report-format`` export was requested.

Not a replacement for ``strix/report/writer.py``'s per-run-dir ``run.json``
(the agent-graph backend's ``--resume`` mechanism) — that is a live/local
resume checkpoint; this is a lightweight, queryable index across every
claude-code/codex scan ever run on this machine. Each record's ``backend``
field says which CLI drove it, so ``--continue``/``--retest`` can relaunch
with the same one.
"""

from __future__ import annotations

import json
import tempfile
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text


_HISTORY_DIR = Path.home() / ".strix" / "runs"

# Canonical phase order used for progress.phases_completed/phases_remaining
# and the percent_complete estimate. Best-effort — a single CLI agent has no
# real phase machine, so phases are inferred from tool names/commands.
ALL_PHASES = ("recon", "tls", "web", "exploit")

_SESSION_LIMIT_MARKERS = (
    "session limit",
    "usage limit",
    "rate limit",
    "token limit",
    "context window",
    "conversation too long",
    "quota exceeded",
)

_TLS_TOOLS = {"testssl", "sslyze"}
_WEB_TOOLS = {"securityheaders", "sqlmap", "ffuf", "nuclei", "dalfox", "nikto", "gobuster"}
_EXPLOIT_TOOLS = {"metasploit", "msfconsole"}
_RECON_TOOLS = {
    "file_list", "file_view", "proxy_list_requests", "proxy_view_request",
    "subfinder", "amass", "nmap", "whois",
}
_TLS_KEYWORDS = ("testssl", "sslyze", "openssl s_client", " tls", " ssl")
_EXPLOIT_KEYWORDS = ("metasploit", "msfconsole", "reverse shell", "exploit-db", "msfvenom")
_WEB_KEYWORDS = ("sqlmap", "ffuf", "nuclei", "dalfox", "nikto", "gobuster", "curl ", "http")
_RECON_KEYWORDS = ("nmap", "whois", "dig ", "dnsrecon", "subfinder", "amass", "nslookup")


_TOOL_NAME_PHASES = (
    (_TLS_TOOLS, "tls"),
    (_WEB_TOOLS, "web"),
    (_EXPLOIT_TOOLS, "exploit"),
    (_RECON_TOOLS, "recon"),
)
_KEYWORD_PHASES = (
    (_TLS_KEYWORDS, "tls"),
    (_EXPLOIT_KEYWORDS, "exploit"),
    (_WEB_KEYWORDS, "web"),
    (_RECON_KEYWORDS, "recon"),
)


def infer_phase(tool: str, args: dict[str, Any] | None = None) -> str | None:
    """Best-effort mapping of a tool call to one of ``ALL_PHASES``.

    Returns ``None`` when the call carries no phase signal (e.g. reading the
    report back) rather than guessing — an unclassified call should not
    silently count as progress.
    """
    name = tool.lower()
    for names, phase in _TOOL_NAME_PHASES:
        if name in names:
            return phase

    haystack = " ".join(str(v) for v in (args or {}).values()).lower()
    if not haystack:
        return None
    for keywords, phase in _KEYWORD_PHASES:
        if any(k in haystack for k in keywords):
            return phase
    return None


def classify_exit_reason(
    returncode: int, tail_text: str, *, finish_scan_called: bool = True
) -> tuple[str, str]:
    """Turn a CLI exit code + its last output lines into (status, exit_reason).

    Session/usage-limit messages are the CLI's own text, printed to stdout
    right before it exits non-zero — there is no structured signal to key off
    of, so this is a substring match against the tail of what it printed.

    A clean (0) exit code on its own is NOT sufficient evidence the scan
    actually ran: a CLI agent can decide on its own to bail out early (e.g.
    its MCP tool connection never came up) and still exit 0, since from the
    CLI's own perspective that's a graceful stop, not a crash. ``finish_scan``
    is the one structural signal that the agent itself considers the
    assessment done, so ``returncode == 0`` only counts as "completed" when
    that tool was actually invoked; otherwise the "success" is treated as a
    failure to complete, regardless of what the CLI's exit code says.
    """
    lowered = (tail_text or "").lower()
    if any(marker in lowered for marker in _SESSION_LIMIT_MARKERS):
        return "interrupted", tail_text.strip() or "Session limit reached"
    if returncode == 0 and finish_scan_called:
        return "completed", "Completed successfully"
    if returncode == 0 and not finish_scan_called:
        reason = tail_text.strip() or "exited without calling finish_scan"
        return "failed", f"Error: assessment never completed ({reason})"
    if tail_text.strip():
        return "failed", f"Error: {tail_text.strip()}"
    return "failed", f"Error: exit code {returncode}"


@dataclass
class RunProgress:
    phases_completed: list[str] = field(default_factory=list)
    phases_remaining: list[str] = field(default_factory=lambda: list(ALL_PHASES))
    last_action: str = ""
    percent_complete: int = 0


@dataclass
class RunRecord:
    run_id: str
    timestamp: str
    target: str
    scan_mode: str = "deep"
    backend: str = "claude-code"
    plugins: list[str] = field(default_factory=list)
    status: str = "running"  # running | completed | failed | interrupted
    exit_reason: str = ""
    duration_seconds: float = 0.0
    findings_count: dict[str, int] = field(
        default_factory=lambda: {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    )
    findings_detail: list[dict[str, str]] = field(default_factory=list)
    report_path: str | None = None
    run_dir: str | None = None
    progress: RunProgress = field(default_factory=RunProgress)
    continuation_prompt: str = ""
    retest_of: str | None = None
    instruction: str | None = None
    finish_scan_called: bool = False

    def _path(self) -> Path:
        return _HISTORY_DIR / f"{self.run_id}.json"

    def save(self) -> None:
        _HISTORY_DIR.mkdir(parents=True, exist_ok=True)
        payload = asdict(self)
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=str(_HISTORY_DIR),
            prefix=f".{self.run_id}.", suffix=".tmp", delete=False,
        ) as tmp:
            json.dump(payload, tmp, indent=2, ensure_ascii=False)
            tmp_path = Path(tmp.name)
        tmp_path.replace(self._path())

    def touch_phase(self, phase: str | None) -> None:
        if not phase:
            return
        changed = False
        if phase not in self.progress.phases_completed:
            self.progress.phases_completed.append(phase)
            changed = True
        if phase in self.progress.phases_remaining:
            self.progress.phases_remaining.remove(phase)
            changed = True
        if changed:
            self._recompute_percent()
        self.save()

    def set_last_action(self, action: str) -> None:
        self.progress.last_action = action
        self.save()

    def mark_finish_scan_called(self) -> None:
        """Structural completion signal: the agent itself invoked
        ``finish_scan``, as opposed to just exiting with code 0 (which can
        also happen when it bails out early, e.g. no working tool
        connection). ``classify_exit_reason`` keys off this instead of
        trusting the exit code alone."""
        self.finish_scan_called = True
        self.save()

    def bump_finding(
        self, *, severity: str, title: str, target: str = "", cwe_id: str = ""
    ) -> None:
        key = severity.strip().lower()
        if key not in self.findings_count:
            key = "info"
        self.findings_count[key] = self.findings_count.get(key, 0) + 1
        self.findings_detail.append(
            {"title": title, "severity": key, "target": target, "cwe_id": cwe_id}
        )
        self.save()

    def finish(self, *, status: str, exit_reason: str, report_path: str | None = None) -> None:
        self.status = status
        self.exit_reason = exit_reason
        if report_path:
            self.report_path = report_path
        if status == "completed":
            # A successful run is done regardless of which phase-inference
            # heuristics happened to fire — e.g. a "quick" scan whose only
            # finding needed no exploitation never touches an exploit-tagged
            # tool, so phases_remaining would otherwise say ["exploit"]
            # forever and the dashboard's progress bar would stay stuck below
            # 100% on a run that actually finished cleanly.
            for phase in self.progress.phases_remaining:
                if phase not in self.progress.phases_completed:
                    self.progress.phases_completed.append(phase)
            self.progress.phases_remaining = []
            self.progress.percent_complete = 100
        try:
            started = datetime.fromisoformat(self.timestamp)
            self.duration_seconds = (datetime.now(UTC) - started).total_seconds()
        except ValueError:
            pass
        self.save()

    def _recompute_percent(self) -> None:
        total = len(self.progress.phases_completed) + len(self.progress.phases_remaining)
        self.progress.percent_complete = (
            round(100 * len(self.progress.phases_completed) / total) if total else 0
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RunRecord:
        progress_data = data.get("progress") or {}
        progress = RunProgress(
            phases_completed=list(progress_data.get("phases_completed", [])),
            phases_remaining=list(progress_data.get("phases_remaining", ALL_PHASES)),
            last_action=progress_data.get("last_action", ""),
            percent_complete=int(progress_data.get("percent_complete", 0)),
        )
        return cls(
            run_id=data["run_id"],
            timestamp=data.get("timestamp", ""),
            target=data.get("target", ""),
            scan_mode=data.get("scan_mode", "deep"),
            backend=data.get("backend", "claude-code"),
            plugins=list(data.get("plugins", [])),
            status=data.get("status", "completed"),
            exit_reason=data.get("exit_reason", ""),
            duration_seconds=float(data.get("duration_seconds", 0.0)),
            findings_count=dict(data.get("findings_count") or {}),
            findings_detail=list(data.get("findings_detail") or []),
            report_path=data.get("report_path"),
            run_dir=data.get("run_dir"),
            progress=progress,
            continuation_prompt=data.get("continuation_prompt", ""),
            retest_of=data.get("retest_of"),
            instruction=data.get("instruction"),
            finish_scan_called=bool(data.get("finish_scan_called", False)),
        )


def create_run(
    *,
    target: str,
    scan_mode: str = "deep",
    backend: str = "claude-code",
    plugins: list[str] | None = None,
    run_dir: str | None = None,
    instruction: str | None = None,
    retest_of: str | None = None,
) -> RunRecord:
    record = RunRecord(
        run_id=uuid.uuid4().hex[:8],
        timestamp=datetime.now(UTC).isoformat(),
        target=target,
        scan_mode=scan_mode,
        backend=backend,
        plugins=list(plugins or []),
        run_dir=run_dir,
        instruction=instruction,
        retest_of=retest_of,
    )
    record.save()
    return record


def _read(path: Path) -> RunRecord | None:
    try:
        return RunRecord.from_dict(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, KeyError):
        return None


def load(run_id: str | None) -> RunRecord | None:
    if not run_id:
        return None
    exact = _HISTORY_DIR / f"{run_id}.json"
    if exact.exists():
        return _read(exact)
    if not _HISTORY_DIR.is_dir():
        return None
    matches = sorted(_HISTORY_DIR.glob(f"{run_id}*.json"))
    if len(matches) == 1:
        return _read(matches[0])
    return None


def find_by_run_dir(run_dir: str | Path) -> RunRecord | None:
    """Find the run-history record for a given ``./strix_runs/<name>/`` dir.

    Lets the dashboard (which navigates by run_dir, agent-graph-style) show
    claude-code progress/percent_complete without needing to know the
    run_id — it just has a directory. Most recent match wins if somehow more
    than one record points at the same dir (shouldn't normally happen).
    """
    if not _HISTORY_DIR.is_dir():
        return None
    target_dir = Path(run_dir).resolve()
    matches = [
        r
        for p in sorted(_HISTORY_DIR.glob("*.json"))
        if (r := _read(p)) is not None and r.run_dir and Path(r.run_dir).resolve() == target_dir
    ]
    if not matches:
        return None
    matches.sort(key=lambda r: r.timestamp, reverse=True)
    return matches[0]


def list_runs(
    *, target: str | None = None, statuses: tuple[str, ...] | None = None
) -> list[RunRecord]:
    if not _HISTORY_DIR.is_dir():
        return []
    records = [r for p in sorted(_HISTORY_DIR.glob("*.json")) if (r := _read(p)) is not None]
    if target:
        needle = target.casefold()
        records = [r for r in records if needle in r.target.casefold()]
    if statuses:
        records = [r for r in records if r.status in statuses]
    records.sort(key=lambda r: r.timestamp, reverse=True)
    return records


def get_last(
    *, target: str | None = None, statuses: tuple[str, ...] | None = None
) -> RunRecord | None:
    records = list_runs(target=target, statuses=statuses)
    return records[0] if records else None


def compare_findings(
    old_findings: list[dict[str, str]], new_findings: list[dict[str, str]]
) -> dict[str, Any]:
    """Diff two ``findings_detail`` lists for a retest.

    Matched by (title, target) case-insensitively — the only identity a
    finding has across independent scans, since ids are freshly generated
    each run.
    """

    def key(f: dict[str, str]) -> tuple[str, str]:
        return (
            str(f.get("title", "")).strip().casefold(),
            str(f.get("target", "")).strip().casefold(),
        )

    old_map = {key(f): f for f in old_findings}
    new_map = {key(f): f for f in new_findings}
    return {
        "fixed": [f for k, f in old_map.items() if k not in new_map],
        "persisting": [f for k, f in old_map.items() if k in new_map],
        "new": [f for k, f in new_map.items() if k not in old_map],
    }


def build_continuation_prompt(record: RunRecord) -> str:
    done = ", ".join(record.progress.phases_completed) or "noch nichts"
    remaining = ", ".join(record.progress.phases_remaining) or "nichts"
    lines = [
        f"Setze den unterbrochenen Scan von {record.target} fort "
        f"(Run {record.run_id}, {record.progress.percent_complete}% abgeschlossen). "
        "Wiederhole KEINE bereits abgeschlossenen Tests.",
        f"Bereits abgeschlossen: {done}.",
        f"Noch offen: {remaining}.",
        f"Letzte Aktion vor dem Abbruch: {record.progress.last_action or 'unbekannt'}.",
    ]
    if record.exit_reason:
        lines.append(f"Abbruchgrund des vorigen Laufs: {record.exit_reason}.")
    if record.findings_detail:
        lines.append(
            "Bereits bestätigte Findings (nicht erneut suchen, nur bei Bedarf verifizieren):"
        )
        for f in record.findings_detail[:20]:
            sev = str(f.get("severity", "")).upper()
            target = f.get("target", "") or record.target
            lines.append(f"  - [{sev}] {f.get('title', '')} ({target})")
    elif any(record.findings_count.values()):
        fc = record.findings_count
        lines.append(
            "Bereits gefundene Schwachstellen (Anzahl): "
            f"Critical {fc.get('critical', 0)}, High {fc.get('high', 0)}, "
            f"Medium {fc.get('medium', 0)}, Low {fc.get('low', 0)}, Info {fc.get('info', 0)}."
        )
    if record.report_path:
        lines.append(
            f"Bisheriger Report liegt unter {record.report_path} — mit read_report prüfen, "
            "bevor neue Tests gestartet werden."
        )
    lines.append("Fokussiere dich ausschliesslich auf die offenen Phasen.")
    return "\n".join(lines)


def _format_duration(seconds: float) -> str:
    total = int(seconds or 0)
    if total < 60:
        return f"{total}s"
    minutes = total // 60
    if minutes < 60:
        return f"{minutes}m"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes}m"


_STATUS_STYLE = {
    "completed": "green",
    "failed": "red",
    "interrupted": "yellow",
    "running": "cyan",
}


def print_runs_report(
    *, target_filter: str | None = None, failed_only: bool = False, console: Console | None = None
) -> None:
    statuses = ("failed", "interrupted") if failed_only else None
    records = list_runs(target=target_filter, statuses=statuses)
    console = console or Console()
    if not records:
        console.print("[dim]No runs recorded yet.[/]")
        return

    table = Table(title="Strix Run History")
    table.add_column("ID", style="bold")
    table.add_column("Backend")
    table.add_column("Target")
    table.add_column("Date")
    table.add_column("Status")
    table.add_column("Findings (C/H/M/L)", justify="right")
    table.add_column("Duration")

    for r in records:
        fc = r.findings_count
        findings = (
            f"{fc.get('critical', 0)}/{fc.get('high', 0)}/"
            f"{fc.get('medium', 0)}/{fc.get('low', 0)}"
        )
        duration = _format_duration(r.duration_seconds)
        if r.status == "interrupted":
            duration += f" ({r.progress.percent_complete}%)"
        style = _STATUS_STYLE.get(r.status, "white")
        table.add_row(
            r.run_id, r.backend, r.target, r.timestamp[:10], f"[{style}]{r.status}[/{style}]",
            findings, duration,
        )
    console.print(table)


def print_retest_summary(
    console: Console, baseline: RunRecord, current: RunRecord, comparison: dict[str, Any]
) -> None:
    fixed, persisting, new = comparison["fixed"], comparison["persisting"], comparison["new"]
    body = Text()
    body.append(f"Baseline run: {baseline.run_id} ({baseline.timestamp[:10]})\n", style="dim")
    body.append(f"Current run:  {current.run_id} ({current.timestamp[:10]})\n", style="dim")
    body.append(f"Fixed:       {len(fixed)}\n", style="green")
    body.append(f"Persisting:  {len(persisting)}\n", style="red")
    body.append(f"New:         {len(new)}\n", style="yellow")
    console.print(Panel(body, title="[bold white]Retest Comparison", border_style="#22c55e"))
