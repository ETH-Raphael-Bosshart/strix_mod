"""Host-side markdown report + CVSS 3.1 scoring for the Claude Code backend.

Deliberately independent of ``strix.report.state.ReportState``: that class is
wired into the agent-graph run lifecycle (telemetry, SARIF export, dedup
across many concurrent subagents) which the Claude Code backend has no
equivalent of — Claude Code itself is the single agent. A flat markdown file
is the simplest thing that a solo CLI-driven run actually needs.
"""

from __future__ import annotations

import math
from datetime import datetime
from pathlib import Path
from typing import Any


class ReportManager:
    def __init__(self, path: Path | None = None) -> None:
        self._path = path

    def set_path(self, path: Path) -> None:
        self._path = path

    def _ensure_header(self) -> None:
        if self._path is None or self._path.exists():
            return
        header = f"""# Security Assessment Report

**Generated:** {datetime.now():%Y-%m-%d %H:%M:%S}
**Backend:** Strix Claude Code

---
"""
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.write_text(header)

    def write(self, arguments: dict[str, Any]) -> str:
        if not self._path:
            return "Error: no report file configured"
        content = arguments.get("content", "")
        section = arguments.get("section", "findings")

        headers = {
            "executive_summary": "\n## Executive Summary\n\n",
            "findings": "\n## Findings\n\n",
            "reconnaissance": "\n## Reconnaissance\n\n",
            "methodology": "\n## Methodology\n\n",
            "appendix": "\n## Appendix\n\n",
        }

        self._ensure_header()
        existing = self._path.read_text()
        section_header = headers.get(section, "\n")
        if section != "findings" and section_header.strip() not in existing:
            content = section_header + content
        else:
            content = "\n" + content

        self._path.write_text(existing + content)
        return f"Appended to report: {self._path}"

    def read(self) -> str:
        if not self._path or not self._path.exists():
            return "Report does not exist yet."
        return self._path.read_text()

    def create_vulnerability(self, arguments: dict[str, Any]) -> str:
        if not self._path:
            return "Error: no report file configured"

        title = arguments.get("title", "")
        cvss_score, severity = _calculate_cvss(
            arguments.get("attack_vector", "N"),
            arguments.get("attack_complexity", "L"),
            arguments.get("privileges_required", "N"),
            arguments.get("user_interaction", "N"),
            arguments.get("scope", "U"),
            arguments.get("confidentiality", "H"),
            arguments.get("integrity", "H"),
            arguments.get("availability", "N"),
        )
        vector = (
            f"CVSS:3.1/AV:{arguments.get('attack_vector', 'N')}"
            f"/AC:{arguments.get('attack_complexity', 'L')}"
            f"/PR:{arguments.get('privileges_required', 'N')}"
            f"/UI:{arguments.get('user_interaction', 'N')}"
            f"/S:{arguments.get('scope', 'U')}"
            f"/C:{arguments.get('confidentiality', 'H')}"
            f"/I:{arguments.get('integrity', 'H')}"
            f"/A:{arguments.get('availability', 'N')}"
        )

        endpoint_line = f"**Endpoint:** {arguments.get('endpoint')}\n" if arguments.get("endpoint") else ""
        method_line = f"**Method:** {arguments.get('method')}\n" if arguments.get("method") else ""

        entry = f"""
### {title}

**Severity:** {severity.upper()} ({cvss_score:.1f})
**CVSS Vector:** `{vector}`
**Target:** {arguments.get('target', '')}
{endpoint_line}{method_line}
#### Description
{arguments.get('description', '')}

#### Impact
{arguments.get('impact', '')}

#### Technical Analysis
{arguments.get('technical_analysis', '')}

#### Proof of Concept
{arguments.get('poc_description', '')}

```
{arguments.get('poc_script_code', '')}
```

#### Remediation
{arguments.get('remediation_steps', '')}

---
"""

        self._ensure_header()
        existing = self._path.read_text()
        if f"### {title}" in existing:
            return f"Duplicate skipped: {title}"
        if "## Findings" not in existing:
            existing += "\n## Findings\n"
        self._path.write_text(existing + entry)

        return f"Vulnerability recorded: {title} ({severity.upper()}, CVSS {cvss_score:.1f})"

    def finish(self, arguments: dict[str, Any]) -> str:
        if not self._path:
            return "Error: no report file configured"

        sections = f"""

# Executive Summary

{arguments.get('executive_summary', '')}

# Methodology

{arguments.get('methodology', '')}

# Technical Analysis

{arguments.get('technical_analysis', '')}

# Recommendations

{arguments.get('recommendations', '')}

---

*Report Completed: {datetime.now():%Y-%m-%d %H:%M:%S}*
"""

        self._ensure_header()
        existing = self._path.read_text()
        self._path.write_text(existing + sections)

        return f"Scan finalized. Report: {self._path}"


def _calculate_cvss(
    av: str, ac: str, pr: str, ui: str, s: str, c: str, i: str, a: str
) -> tuple[float, str]:
    av_s = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
    ac_s = {"L": 0.77, "H": 0.44}
    pr_u = {"N": 0.85, "L": 0.62, "H": 0.27}
    pr_c = {"N": 0.85, "L": 0.68, "H": 0.50}
    ui_s = {"N": 0.85, "R": 0.62}
    cia = {"N": 0, "L": 0.22, "H": 0.56}

    av_v = av_s.get(av, 0.85)
    ac_v = ac_s.get(ac, 0.77)
    ui_v = ui_s.get(ui, 0.85)
    pr_v = pr_c.get(pr, 0.85) if s == "C" else pr_u.get(pr, 0.85)
    c_v, i_v, a_v = cia.get(c, 0), cia.get(i, 0), cia.get(a, 0)

    iss = 1 - ((1 - c_v) * (1 - i_v) * (1 - a_v))
    impact = 6.42 * iss if s == "U" else 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * av_v * ac_v * pr_v * ui_v

    if impact <= 0:
        score = 0.0
    elif s == "U":
        score = min(impact + exploitability, 10)
    else:
        score = min(1.08 * (impact + exploitability), 10)

    score = math.ceil(score * 10) / 10

    if score == 0:
        sev = "none"
    elif score < 4.0:
        sev = "low"
    elif score < 7.0:
        sev = "medium"
    elif score < 9.0:
        sev = "high"
    else:
        sev = "critical"

    return score, sev
