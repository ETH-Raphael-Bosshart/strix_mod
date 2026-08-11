"""Threat feed watcher: CISA KEV + Exploit-DB, matched against a scan's detected
tech stack to trigger an emergency re-scan when something newly-exploited applies.

Follows the same cache-in-``~/.strix``, rate-limited-refresh pattern as
``strix.interface.update_check`` — a local JSON cache, refreshed at most once
per hour, so repeated ``check_and_trigger()`` calls across a scan's lifetime
don't hammer either feed.
"""

from __future__ import annotations

import json
import logging
import time
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import requests


logger = logging.getLogger(__name__)

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EXPLOITDB_RSS_URL = "https://www.exploit-db.com/rss.xml"
REFRESH_INTERVAL_SECONDS = 60 * 60
_REQUEST_TIMEOUT_SECONDS = 15
_DEFAULT_CACHE_PATH = Path.home() / ".strix" / "threat-feed-cache.json"


@dataclass
class ThreatMatch:
    """One tech-stack entry matched against a live feed item."""

    tech: str
    source: str  # "cisa_kev" | "exploitdb"
    identifier: str  # CVE ID or EDB ID
    title: str
    is_known_exploited: bool  # True for CISA KEV (confirmed active exploitation)
    url: str = ""


class ThreatFeed:
    """Fetches and caches CISA KEV + Exploit-DB, matches against a tech stack."""

    def __init__(self, cache_path: Path | None = None) -> None:
        self._cache_path = cache_path or _DEFAULT_CACHE_PATH

    def _read_cache(self) -> dict[str, Any]:
        try:
            with self._cache_path.open(encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError):
            return {}
        return data if isinstance(data, dict) else {}

    def _write_cache(self, data: dict[str, Any]) -> None:
        try:
            self._cache_path.parent.mkdir(parents=True, exist_ok=True)
            self._cache_path.write_text(json.dumps(data), encoding="utf-8")
        except OSError:
            logger.exception("Failed to write threat feed cache")

    def _fetch_kev(self) -> list[dict[str, Any]]:
        resp = requests.get(CISA_KEV_URL, timeout=_REQUEST_TIMEOUT_SECONDS)
        resp.raise_for_status()
        return list(resp.json().get("vulnerabilities", []))

    def _fetch_exploitdb(self) -> list[dict[str, Any]]:
        resp = requests.get(EXPLOITDB_RSS_URL, timeout=_REQUEST_TIMEOUT_SECONDS)
        resp.raise_for_status()
        root = ET.fromstring(resp.text)  # noqa: S314 - fixed, trusted feed URL, not user input
        entries = []
        for item in root.iter("item"):
            title = (item.findtext("title") or "").strip()
            link = (item.findtext("link") or "").strip()
            if title:
                entries.append({"title": title, "link": link})
        return entries

    def is_stale(self) -> bool:
        cache = self._read_cache()
        fetched_at = cache.get("fetched_at")
        if not isinstance(fetched_at, int | float):
            return True
        return (time.time() - fetched_at) >= REFRESH_INTERVAL_SECONDS

    def refresh(self, *, force: bool = False) -> bool:
        """Fetch both feeds and update the cache if stale (or ``force``d).

        Returns True if a fetch was attempted (regardless of per-source
        success — partial failures are cached as empty lists rather than
        raising, so one feed being down never blocks the other or crashes
        the calling scan).
        """
        if not force and not self.is_stale():
            return False

        kev: list[dict[str, Any]] = []
        exploitdb: list[dict[str, Any]] = []
        try:
            kev = self._fetch_kev()
        except Exception:
            logger.exception("CISA KEV feed refresh failed")
        try:
            exploitdb = self._fetch_exploitdb()
        except Exception:
            logger.exception("Exploit-DB feed refresh failed")

        self._write_cache({"fetched_at": time.time(), "kev": kev, "exploitdb": exploitdb})
        return True

    def check_and_trigger(self, tech_stack: list[str]) -> list[ThreatMatch]:
        """Refresh if stale, then match ``tech_stack`` keywords against both feeds.

        A non-empty result (especially any ``is_known_exploited`` entry)
        means the caller should switch the scan into emergency mode — that
        decision is the caller's, this only reports matches.
        """
        self.refresh()
        cache = self._read_cache()
        needles = [t.lower() for t in tech_stack if t]
        if not needles:
            return []

        matches: list[ThreatMatch] = []
        for entry in cache.get("kev", []):
            haystack = " ".join(
                str(entry.get(k, ""))
                for k in ("vendorProject", "product", "vulnerabilityName")
            ).lower()
            for tech in needles:
                if tech in haystack:
                    matches.append(
                        ThreatMatch(
                            tech=tech,
                            source="cisa_kev",
                            identifier=str(entry.get("cveID", "")),
                            title=str(entry.get("vulnerabilityName", "")),
                            is_known_exploited=True,
                            url=(
                                f"https://nvd.nist.gov/vuln/detail/{entry.get('cveID', '')}"
                                if entry.get("cveID")
                                else ""
                            ),
                        )
                    )
                    break

        for entry in cache.get("exploitdb", []):
            title = str(entry.get("title", ""))
            haystack = title.lower()
            for tech in needles:
                if tech in haystack:
                    matches.append(
                        ThreatMatch(
                            tech=tech,
                            source="exploitdb",
                            identifier=title,
                            title=title,
                            is_known_exploited=False,
                            url=str(entry.get("link", "")),
                        )
                    )
                    break

        return matches

    def stats(self) -> dict[str, Any]:
        cache = self._read_cache()
        return {
            "kev_count": len(cache.get("kev", [])),
            "exploitdb_count": len(cache.get("exploitdb", [])),
            "fetched_at": cache.get("fetched_at"),
            "stale": self.is_stale(),
        }


def is_emergency(matches: list[ThreatMatch]) -> bool:
    """True if any match is a confirmed-actively-exploited CISA KEV entry."""
    return any(m.is_known_exploited for m in matches)


def matches_to_dicts(matches: list[ThreatMatch]) -> list[dict[str, Any]]:
    return [asdict(m) for m in matches]
