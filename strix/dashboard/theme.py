"""Hypermodern dark "ops console" theme for the Streamlit dashboard.

Pure CSS injected into Streamlit's existing DOM via ``st.markdown(...,
unsafe_allow_html=True)`` — no custom widgets, so every existing
``st.metric``/``st.progress``/``st.button`` call keeps working exactly as
before and stays testable via the ``FakeStreamlit`` double in
``tests/test_dashboard_app.py``; only the paint job changes.

Colors/fonts intentionally echo ``strix/backends/claude_code/report_style.css``
(same JetBrains Mono, same severity palette) so the live dashboard and the
generated PDF/HTML report read as one product.
"""

from __future__ import annotations

from typing import Any


_CSS = """
<style>
:root {
  --bg-0: #05080c;
  --bg-1: #0a0f16;
  --panel: #0d141d;
  --panel-2: #101a25;
  --border: #1c2b3a;
  --accent: #39ff9d;
  --accent-dim: #1f8f5c;
  --accent-2: #22d3ee;
  --critical: #ff3b5c;
  --high: #ff8a3d;
  --medium: #ffcf4d;
  --low: #22d3ee;
  --info: #6b8394;
  --text: #d7e6ee;
  --muted: #6b8394;
  --mono: 'JetBrains Mono', 'Fira Code', ui-monospace, SFMono-Regular, Consolas, monospace;
}

/* Streamlit's own chrome (sidebar collapse arrow, expander caret, ...) is a
   ligature icon font: the element's text content is a literal name like
   "keyboard_double_arrow_left", rendered as a glyph only by that font.
   Excluded from the blanket monospace rule below, or it renders as raw text. */
html, body,
[class^="st-"]:not([data-testid="stIconMaterial"]),
[class*=" st-"]:not([data-testid="stIconMaterial"]),
.stMarkdown, .stText, p, span:not([data-testid="stIconMaterial"]), div, label {
  font-family: var(--mono) !important;
}

[data-testid="stAppViewContainer"] {
  background:
    linear-gradient(rgba(57,255,157,0.035) 1px, transparent 1px) 0 0 / 100% 28px,
    radial-gradient(circle at 15% 0%, #0e1a24 0%, var(--bg-0) 55%) !important;
  color: var(--text);
}
[data-testid="stHeader"] { background: transparent !important; }
[data-testid="stSidebar"] {
  background: var(--bg-1) !important;
  border-right: 1px solid var(--border);
}
[data-testid="stSidebar"] * { color: var(--text) !important; }

/* --- Ops-console banner shown above the page title --------------------- */
.strix-banner {
  display: flex; align-items: center; justify-content: space-between;
  border: 1px solid var(--border);
  border-left: 3px solid var(--accent);
  background: linear-gradient(90deg, rgba(57,255,157,0.07), transparent 60%), var(--panel);
  border-radius: 6px;
  padding: 0.7rem 1.1rem;
  margin-bottom: 1.1rem;
  box-shadow: 0 0 24px rgba(57,255,157,0.06);
}
.strix-banner .lhs { display: flex; align-items: center; gap: 0.7rem; }
.strix-banner .dot {
  width: 10px; height: 10px; border-radius: 50%;
  background: var(--accent);
  box-shadow: 0 0 8px var(--accent), 0 0 16px var(--accent);
  animation: strix-pulse 1.6s ease-in-out infinite;
}
.strix-banner .title {
  font-weight: 800; letter-spacing: 0.14em; text-transform: uppercase;
  color: var(--accent); font-size: 0.95rem;
}
.strix-banner .sub { color: var(--muted); font-size: 0.78rem; letter-spacing: 0.02em; }
@keyframes strix-pulse {
  0%, 100% { opacity: 1; transform: scale(1); }
  50% { opacity: 0.35; transform: scale(0.8); }
}

h1, h2, h3 {
  color: var(--accent) !important;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  font-weight: 800 !important;
}
h1::before { content: "// "; color: var(--accent-dim); }
h2::before, h3::before { content: "> "; color: var(--accent-dim); }

/* --- Sidebar nav ---------------------------------------------------------*/
[data-testid="stSidebar"] h1, [data-testid="stSidebar"] h2 { color: var(--accent) !important; }
[data-testid="stSidebarUserContent"] [role="radiogroup"] label {
  border: 1px solid transparent;
  border-radius: 4px;
  padding: 0.15rem 0.4rem;
}
[data-testid="stSidebarUserContent"] [role="radiogroup"] label:hover {
  border-color: var(--border);
  background: var(--panel-2);
}

/* --- Metrics -> LED stat tiles ------------------------------------------*/
[data-testid="stMetric"] {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 0.7rem 1rem;
  box-shadow: inset 0 0 0 1px rgba(57,255,157,0.03), 0 0 18px rgba(0,0,0,0.35);
}
[data-testid="stMetricLabel"] {
  color: var(--muted) !important;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  font-size: 0.68rem !important;
}
[data-testid="stMetricValue"] {
  color: var(--accent) !important;
  font-weight: 800 !important;
  text-shadow: 0 0 12px rgba(57,255,157,0.35);
}

/* --- Progress bars -> glowing scan bar -----------------------------------*/
.stProgress > div > div { background: var(--panel-2) !important; border-radius: 999px; }
.stProgress > div > div > div {
  background: linear-gradient(90deg, var(--accent-2), var(--accent)) !important;
  box-shadow: 0 0 10px var(--accent), 0 0 2px var(--accent-2);
  border-radius: 999px;
}

/* --- Buttons --------------------------------------------------------------*/
.stButton > button, .stDownloadButton > button {
  background: var(--panel) !important;
  color: var(--accent) !important;
  border: 1px solid var(--accent-dim) !important;
  border-radius: 4px !important;
  font-family: var(--mono) !important;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  font-size: 0.78rem !important;
}
.stButton > button:hover, .stDownloadButton > button:hover {
  border-color: var(--accent) !important;
  box-shadow: 0 0 12px rgba(57,255,157,0.35);
  color: #eafff5 !important;
}
.stButton > button[kind="primary"] {
  background: linear-gradient(90deg, var(--accent-dim), var(--accent)) !important;
  color: #04140b !important;
  border: none !important;
  font-weight: 800 !important;
}

/* --- Expanders / code blocks ----------------------------------------------*/
[data-testid="stExpander"] {
  background: var(--panel) !important;
  border: 1px solid var(--border) !important;
  border-radius: 6px !important;
}
[data-testid="stCodeBlock"] pre, code {
  font-family: var(--mono) !important;
  background: #05090d !important;
  border: 1px solid var(--border) !important;
}

/* --- Alerts (info/error/success/warning) ----------------------------------*/
[data-testid="stAlert"] { border-radius: 6px !important; font-family: var(--mono) !important; }

/* --- Phase chips (used by the run-progress panel) -------------------------*/
.strix-phase-row { display: flex; flex-wrap: wrap; gap: 0.5rem; margin: 0.4rem 0 0.9rem; }
.strix-phase-chip {
  border: 1px solid var(--border);
  border-radius: 999px;
  padding: 0.25rem 0.75rem;
  font-size: 0.72rem;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--muted);
  background: var(--panel);
}
.strix-phase-chip.done {
  color: #04140b;
  background: var(--accent);
  border-color: var(--accent);
  box-shadow: 0 0 10px rgba(57,255,157,0.45);
}
.strix-phase-chip.pending { color: var(--muted); }

.strix-last-action {
  font-family: var(--mono);
  font-size: 0.82rem;
  color: var(--accent-2);
  background: #05090d;
  border: 1px solid var(--border);
  border-left: 3px solid var(--accent-2);
  border-radius: 4px;
  padding: 0.5rem 0.75rem;
  margin-bottom: 0.6rem;
  white-space: pre-wrap;
  word-break: break-word;
}
.strix-last-action::before { content: "$ "; color: var(--accent-dim); }

.strix-status-led {
  display: inline-block; width: 9px; height: 9px; border-radius: 50%;
  margin-right: 0.4rem; vertical-align: middle;
}
.strix-status-led.completed { background: var(--accent); box-shadow: 0 0 8px var(--accent); }
.strix-status-led.interrupted { background: var(--medium); box-shadow: 0 0 8px var(--medium); }
.strix-status-led.failed { background: var(--critical); box-shadow: 0 0 8px var(--critical); }
.strix-status-led.running {
  background: var(--accent-2); box-shadow: 0 0 8px var(--accent-2);
  animation: strix-pulse 1.2s ease-in-out infinite;
}
</style>
"""


def inject_theme(st: Any) -> None:
    st.markdown(_CSS, unsafe_allow_html=True)


def render_banner(st: Any, subtitle: str) -> None:
    st.markdown(
        f"""
        <div class="strix-banner">
          <div class="lhs">
            <span class="dot"></span>
            <span class="title">Strix // Offensive Security Console</span>
          </div>
          <span class="sub">{subtitle}</span>
        </div>
        """,
        unsafe_allow_html=True,
    )


SEVERITY_DOT = {
    "Critical": "🔴",
    "High": "🟠",
    "Medium": "🟡",
    "Low": "🔵",
    "Informational": "⚪",
}


_STATUS_LABELS = {
    "completed": "COMPLETED",
    "failed": "FAILED",
    "interrupted": "INTERRUPTED",
    "running": "RUNNING",
}


def render_scan_progress(st: Any, record: Any) -> None:
    """Renders a live progress bar + phase checklist + last-action line for
    one ``run_history.RunRecord``. Pure presentation — callers decide when
    there's a record worth showing (e.g. only on the currently-viewed run)."""
    progress = record.progress
    status_label = _STATUS_LABELS.get(record.status, record.status.upper())
    led = f'<span class="strix-status-led {record.status}"></span>'
    st.markdown(
        f"{led}**Scan Progress — {status_label}** &nbsp;"
        f"<span style='color:var(--muted)'>run {record.run_id}</span>",
        unsafe_allow_html=True,
    )
    st.progress(
        min(1.0, max(0.0, progress.percent_complete / 100)),
        text=f"{progress.percent_complete}% complete",
    )

    done_chips = "".join(
        f'<span class="strix-phase-chip done">{phase}</span>'
        for phase in progress.phases_completed
    )
    pending_chips = "".join(
        f'<span class="strix-phase-chip pending">{phase}</span>'
        for phase in progress.phases_remaining
    )
    chips = done_chips + pending_chips
    st.markdown(f'<div class="strix-phase-row">{chips}</div>', unsafe_allow_html=True)

    if progress.last_action:
        st.markdown(
            f'<div class="strix-last-action">{progress.last_action}</div>', unsafe_allow_html=True
        )
    if record.exit_reason and record.status in ("failed", "interrupted"):
        st.caption(f"Exit reason: {record.exit_reason}")
