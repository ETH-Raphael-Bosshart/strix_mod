"""Generates an audit-grade PDF report via WeasyPrint.

Renders the exact same Jinja2 template + stylesheet the HTML export uses
(``HTMLReportGenerator.render_html``) through a real CSS engine, so
``@page`` margins/running page numbers, the ``target-counter``-driven table
of contents, finding-card borders, and code-block styling are all honored
identically in both formats — one template, one stylesheet, two outputs.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from weasyprint import HTML

from strix.reporting.generators.html_generator import HTMLReportGenerator


if TYPE_CHECKING:
    from strix.reporting.models import PentestReport


class PDFReportGenerator:
    """Generates an audit-grade PDF report by rendering the HTML report to PDF."""

    def __init__(self) -> None:
        self._html_generator = HTMLReportGenerator()

    def generate(self, report: PentestReport, output_path: str) -> str:
        html = self._html_generator.render_html(report)
        HTML(string=html).write_pdf(output_path)
        return output_path
