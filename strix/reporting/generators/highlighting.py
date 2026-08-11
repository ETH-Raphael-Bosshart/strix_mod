"""Pygments-backed syntax highlighting for PoC code / raw tool output in reports.

Emits short token classes (``hl-k``, ``hl-s1``, ``hl-nf``, ...) matching the
palette defined in ``strix/backends/claude_code/report_style.css`` — no
generated Pygments stylesheet is shipped or linked, keeping the report a
single self-contained HTML/PDF artifact.
"""

from __future__ import annotations

import html

from pygments import highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import BashLexer, HttpLexer, PythonLexer, get_lexer_by_name, guess_lexer
from pygments.lexers.special import TextLexer
from pygments.util import ClassNotFound


_FORMATTER = HtmlFormatter(nowrap=True, classprefix="hl-")

_LANGUAGE_ALIASES = {
    "shell": "bash",
    "sh": "bash",
    "console": "bash",
    "terminal": "bash",
    "http": "http",
    "python3": "python",
    "py": "python",
}


def _resolve_lexer(language: str | None, code: str) -> object:
    hint = _LANGUAGE_ALIASES.get((language or "").strip().lower(), (language or "").strip().lower())
    if hint:
        try:
            return get_lexer_by_name(hint)
        except ClassNotFound:
            pass
    stripped = code.lstrip()
    if stripped.startswith(("HTTP/1.", "HTTP/2", "GET ", "POST ", "PUT ", "DELETE ", "HEAD ")):
        return HttpLexer()
    if stripped.startswith(("$ ", "# ", "#!/bin/", "#!/usr/bin/env")):
        return BashLexer()
    try:
        lexer = guess_lexer(code)
    except ClassNotFound:
        return PythonLexer()
    if isinstance(lexer, TextLexer):
        return BashLexer()
    return lexer


def highlight_code(code: str, language: str | None = None) -> str:
    """Return an HTML fragment (``<pre class="code-block"><code>...</code></pre>``)
    with Pygments token spans, safe to insert into a Jinja2 ``|safe`` slot.

    Falls back to a plain HTML-escaped block if Pygments can't tokenize the
    input for any reason — highlighting is a cosmetic nicety, never a reason
    to lose the underlying evidence text.
    """
    if not code:
        return ""
    try:
        lexer = _resolve_lexer(language, code)
        body = highlight(code, lexer, _FORMATTER)
    except Exception:  # noqa: BLE001
        body = html.escape(code)
    return f'<pre class="code-block"><code>{body}</code></pre>'
