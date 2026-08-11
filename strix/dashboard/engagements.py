"""Engagement registry: named WireGuard tunnels a scan can be routed
through, selectable from the dashboard's New Scan page.

An engagement doesn't make the dashboard *do* any tunnel switching — WireGuard
routes by AllowedIPs at the OS level, so as long as a target's IP falls
inside the engagement's CIDR the traffic already goes through the right
peer automatically. This registry exists so a scan can be *labeled* with
which customer/engagement it belongs to, for the New Scan picker and the
audit trail — see strix.dashboard.scan_launcher.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


_DEFAULT_STORE_PATH = Path.home() / ".strix" / "engagements.json"


@dataclass
class Engagement:
    name: str
    allowed_cidr: str = ""
    wireguard_peer_pubkey: str = ""
    notes: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


def _store_path(store_path: Path | None) -> Path:
    return store_path or _DEFAULT_STORE_PATH


def load_engagements(store_path: Path | None = None) -> list[Engagement]:
    path = _store_path(store_path)
    if not path.exists():
        return []
    try:
        raw: list[dict[str, Any]] = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return [Engagement(**entry) for entry in raw]


def save_engagements(engagements: list[Engagement], store_path: Path | None = None) -> None:
    path = _store_path(store_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps([asdict(e) for e in engagements], indent=2), encoding="utf-8"
    )


def add_engagement(engagement: Engagement, store_path: Path | None = None) -> None:
    engagements = load_engagements(store_path)
    if any(e.name == engagement.name for e in engagements):
        raise ValueError(f"Engagement {engagement.name!r} already exists")
    engagements.append(engagement)
    save_engagements(engagements, store_path)


def remove_engagement(name: str, store_path: Path | None = None) -> bool:
    engagements = load_engagements(store_path)
    remaining = [e for e in engagements if e.name != name]
    if len(remaining) == len(engagements):
        return False
    save_engagements(remaining, store_path)
    return True


def get_engagement(name: str, store_path: Path | None = None) -> Engagement | None:
    return next((e for e in load_engagements(store_path) if e.name == name), None)
