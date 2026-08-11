"""Machine-readable JSON export, for CI/CD pipelines."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from strix.reporting.models import PentestReport


class JSONReportGenerator:
    """Serializes a PentestReport to a full-fidelity JSON file."""

    def generate(self, report: PentestReport, output_path: str) -> str:
        Path(output_path).write_text(
            json.dumps(report.to_dict(), indent=2), encoding="utf-8"
        )
        return output_path
