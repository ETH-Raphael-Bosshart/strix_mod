"""Executive briefing: a self-contained, offline HTML slide deck (no
external CDN/JS — a portable, dependency-free take on the reveal.js
concept) covering Executive Summary, Top 5 Risks, Compliance Status,
Roadmap, and Methodology, for C-level presentations.

Every report-derived string is HTML-escaped: a pentest report can
legitimately contain a finding whose title/description IS an XSS payload
(that's what got reported) — rendering it unescaped into a file meant to be
opened in a browser during a presentation would be a self-inflicted XSS.
"""

from __future__ import annotations

import html
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from pathlib import Path

_SEVERITY_RANK = {"Informational": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}

_DECK_CSS = """
* { box-sizing: border-box; }
body { margin: 0; font-family: -apple-system, Segoe UI, Roboto, sans-serif; background: #0f172a; }
.deck { }
.slide {
  min-height: 100vh; display: none; flex-direction: column; justify-content: center;
  padding: 4rem 6rem; color: #e2e8f0;
}
.slide.active { display: flex; }
.slide h1 { font-size: 2.5rem; color: #60a5fa; margin-bottom: 2rem; }
.slide-body { font-size: 1.25rem; line-height: 1.7; }
.slide-body ol, .slide-body ul { padding-left: 1.5rem; }
.slide-body li { margin-bottom: 0.75rem; }
.deck-nav {
  position: fixed; bottom: 1.5rem; right: 1.5rem; display: flex; gap: 1rem;
  align-items: center; color: #94a3b8; font-family: monospace;
}
.deck-nav button {
  background: #1e293b; color: #e2e8f0; border: 1px solid #334155; border-radius: 6px;
  padding: 0.5rem 1rem; cursor: pointer; font-size: 1rem;
}
.deck-nav button:hover { background: #334155; }
@media print {
  .slide { display: flex !important; page-break-after: always; }
  .deck-nav { display: none; }
}
"""

_DECK_SCRIPT = """
(function () {
  var slides = document.querySelectorAll('.slide');
  var counter = document.getElementById('counter');
  var index = 0;
  function show(i) {
    index = Math.max(0, Math.min(i, slides.length - 1));
    slides.forEach(function (s, n) { s.classList.toggle('active', n === index); });
    counter.textContent = (index + 1) + ' / ' + slides.length;
  }
  document.getElementById('prev').onclick = function () { show(index - 1); };
  document.getElementById('next').onclick = function () { show(index + 1); };
  document.addEventListener('keydown', function (e) {
    if (e.key === 'ArrowRight') show(index + 1);
    if (e.key === 'ArrowLeft') show(index - 1);
  });
  show(0);
})();
"""


def _esc(value: Any) -> str:
    return html.escape(str(value))


def _top_risks(report: dict[str, Any], limit: int = 5) -> list[dict[str, Any]]:
    findings = report.get("findings", [])
    return sorted(
        findings,
        key=lambda f: (
            _SEVERITY_RANK.get(f.get("severity", ""), 0),
            f.get("cvss", {}).get("score", 0),
        ),
        reverse=True,
    )[:limit]


def _executive_summary_text(report: dict[str, Any]) -> str:
    total = report.get("total_findings", len(report.get("findings", [])))
    critical = report.get("critical_count", 0)
    high = report.get("high_count", 0)
    rating = report.get("overall_risk_rating", "Unknown")
    target = report.get("target") or "the target"
    return (
        f"This assessment of {_esc(target)} identified {_esc(total)} finding(s), "
        f"including {_esc(critical)} critical and {_esc(high)} high-severity issue(s). "
        f"Overall risk rating: {_esc(rating)}."
    )


def _roadmap_items(report: dict[str, Any]) -> list[str]:
    """Remediation priority buckets derived from what's actually in the
    report, not generic boilerplate."""
    findings = report.get("findings", [])
    immediate = [f for f in findings if f.get("severity") in ("Critical", "High")]
    near_term = [f for f in findings if f.get("severity") == "Medium"]
    items = []
    if immediate:
        items.append(f"Immediate (0-7 days): remediate {len(immediate)} critical/high finding(s)")
    if near_term:
        items.append(f"Short-term (30 days): address {len(near_term)} medium finding(s)")
    items.append(
        "Ongoing: re-scan after fixes to confirm remediation "
        "(strix.reporting.before_after generates a before/after delta)"
    )
    return items


def _slide(title: str, body_html: str) -> str:
    return (
        f'<section class="slide"><h1>{_esc(title)}</h1>'
        f'<div class="slide-body">{body_html}</div></section>'
    )


def _executive_summary_slide(report: dict[str, Any]) -> str:
    return _slide("Executive Summary", f"<p>{_executive_summary_text(report)}</p>")


def _top_risks_slide(report: dict[str, Any]) -> str:
    top_risks = _top_risks(report)
    if not top_risks:
        return _slide("Top 5 Risks", "<p>No findings recorded.</p>")
    items = "".join(
        f"<li><strong>{_esc(f.get('severity'))}</strong>: {_esc(f.get('title'))} "
        f"(CVSS {_esc(f.get('cvss', {}).get('score', 0))})</li>"
        for f in top_risks
    )
    return _slide("Top 5 Risks", f"<ol>{items}</ol>")


def _compliance_slide(report: dict[str, Any]) -> str:
    compliance = report.get("compliance_score", {})
    if not compliance:
        return _slide("Compliance Status", "<p>No compliance scoring available.</p>")
    items = "".join(
        f"<li>{_esc(framework)}: {_esc(f'{score:.0f}')}%</li>"
        for framework, score in compliance.items()
    )
    return _slide("Compliance Status", f"<ul>{items}</ul>")


def _roadmap_slide(report: dict[str, Any]) -> str:
    items = "".join(f"<li>{_esc(item)}</li>" for item in _roadmap_items(report))
    return _slide("Remediation Roadmap", f"<ul>{items}</ul>")


def _methodology_slide(report: dict[str, Any]) -> str:
    methodology = report.get("methodology") or (
        "Automated + human-validated penetration testing using Strix."
    )
    standards = report.get("standards", [])
    standards_html = f"<p>Standards: {_esc(', '.join(standards))}</p>" if standards else ""
    return _slide("Methodology", f"<p>{_esc(methodology)}</p>{standards_html}")


def _wrap_deck(target: str, slides: list[str]) -> str:
    slides_html = "\n".join(slides)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Executive Briefing — {_esc(target)}</title>
<style>{_DECK_CSS}</style>
</head>
<body>
<div class="deck">
{slides_html}
</div>
<div class="deck-nav">
  <button id="prev" type="button">&larr;</button>
  <span id="counter"></span>
  <button id="next" type="button">&rarr;</button>
</div>
<script>{_DECK_SCRIPT}</script>
</body>
</html>
"""


def generate_executive_briefing(report: dict[str, Any]) -> str:
    """Returns the complete, self-contained HTML slide deck as a string."""
    target = report.get("target") or "Unknown Target"
    slides = [
        _executive_summary_slide(report),
        _top_risks_slide(report),
        _compliance_slide(report),
        _roadmap_slide(report),
        _methodology_slide(report),
    ]
    return _wrap_deck(target, slides)


def save_executive_briefing(report: dict[str, Any], output_path: Path) -> Path:
    output_path.write_text(generate_executive_briefing(report), encoding="utf-8")
    return output_path
