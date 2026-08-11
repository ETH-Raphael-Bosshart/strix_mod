"""Tests for strix.intel.threat_feed (Group 1 intelligence layer)."""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING, Any

import requests

from strix.intel.threat_feed import (
    ThreatFeed,
    ThreatMatch,
    is_emergency,
    matches_to_dicts,
)


if TYPE_CHECKING:
    from pathlib import Path

    import pytest


class _FakeResponse:
    def __init__(self, status_code: int = 200, payload: Any = None, text: str = "") -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = text

    def json(self) -> Any:
        return self._payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"status {self.status_code}")


_KEV_PAYLOAD = {
    "vulnerabilities": [
        {
            "cveID": "CVE-2024-9999",
            "vendorProject": "Acme",
            "product": "Widget Server",
            "vulnerabilityName": "Acme Widget Server RCE",
        },
        {
            "cveID": "CVE-2024-8888",
            "vendorProject": "Other",
            "product": "Unrelated Thing",
            "vulnerabilityName": "Unrelated Thing Overflow",
        },
    ]
}

_EXPLOITDB_RSS = """<?xml version="1.0"?>
<rss><channel>
<item><title>Widget Server 2.0 - Remote Code Execution</title>
<link>https://www.exploit-db.com/exploits/12345</link></item>
<item><title>Totally Different App - SQL Injection</title>
<link>https://www.exploit-db.com/exploits/54321</link></item>
</channel></rss>"""


def _cache_path(tmp_path: Path) -> Path:
    return tmp_path / "threat-feed-cache.json"


def test_is_stale_true_when_no_cache(tmp_path: Path) -> None:
    feed = ThreatFeed(cache_path=_cache_path(tmp_path))
    assert feed.is_stale() is True


def test_is_stale_false_within_refresh_window(tmp_path: Path) -> None:
    path = _cache_path(tmp_path)
    feed = ThreatFeed(cache_path=path)
    feed._write_cache({"fetched_at": time.time(), "kev": [], "exploitdb": []})
    assert feed.is_stale() is False


def test_is_stale_true_when_expired(tmp_path: Path) -> None:
    path = _cache_path(tmp_path)
    feed = ThreatFeed(cache_path=path)
    feed._write_cache(
        {"fetched_at": time.time() - 999999, "kev": [], "exploitdb": []}
    )
    assert feed.is_stale() is True


def test_refresh_fetches_and_caches_both_feeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_get(url: str, **_kwargs: Any) -> _FakeResponse:
        if "cisa.gov" in url:
            return _FakeResponse(payload=_KEV_PAYLOAD)
        return _FakeResponse(text=_EXPLOITDB_RSS)

    monkeypatch.setattr(requests, "get", fake_get)
    feed = ThreatFeed(cache_path=_cache_path(tmp_path))

    refreshed = feed.refresh()
    assert refreshed is True

    cache = feed._read_cache()
    assert len(cache["kev"]) == 2
    assert len(cache["exploitdb"]) == 2
    assert feed.is_stale() is False


def test_refresh_skips_when_not_stale(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []
    monkeypatch.setattr(
        requests, "get", lambda *_a, **_k: calls.append(1) or _FakeResponse(payload={})
    )
    feed = ThreatFeed(cache_path=_cache_path(tmp_path))
    feed._write_cache({"fetched_at": time.time(), "kev": [], "exploitdb": []})

    refreshed = feed.refresh()
    assert refreshed is False
    assert calls == []


def test_refresh_force_ignores_freshness(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        requests, "get", lambda *_a, **_k: _FakeResponse(payload=_KEV_PAYLOAD, text=_EXPLOITDB_RSS)
    )
    feed = ThreatFeed(cache_path=_cache_path(tmp_path))
    feed._write_cache({"fetched_at": time.time(), "kev": [], "exploitdb": []})

    refreshed = feed.refresh(force=True)
    assert refreshed is True


def test_refresh_one_feed_down_does_not_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_get(url: str, **_kwargs: Any) -> _FakeResponse:
        if "cisa.gov" in url:
            raise requests.ConnectionError("KEV feed unreachable")
        return _FakeResponse(text=_EXPLOITDB_RSS)

    monkeypatch.setattr(requests, "get", fake_get)
    feed = ThreatFeed(cache_path=_cache_path(tmp_path))

    refreshed = feed.refresh()
    assert refreshed is True
    cache = feed._read_cache()
    assert cache["kev"] == []
    assert len(cache["exploitdb"]) == 2


def test_check_and_trigger_matches_kev_and_exploitdb(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_get(url: str, **_kwargs: Any) -> _FakeResponse:
        if "cisa.gov" in url:
            return _FakeResponse(payload=_KEV_PAYLOAD)
        return _FakeResponse(text=_EXPLOITDB_RSS)

    monkeypatch.setattr(requests, "get", fake_get)
    feed = ThreatFeed(cache_path=_cache_path(tmp_path))

    matches = feed.check_and_trigger(["widget server"])

    sources = {m.source for m in matches}
    assert sources == {"cisa_kev", "exploitdb"}
    kev_match = next(m for m in matches if m.source == "cisa_kev")
    assert kev_match.identifier == "CVE-2024-9999"
    assert kev_match.is_known_exploited is True


def test_check_and_trigger_no_match_returns_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        requests, "get", lambda *_a, **_k: _FakeResponse(payload=_KEV_PAYLOAD, text=_EXPLOITDB_RSS)
    )
    feed = ThreatFeed(cache_path=_cache_path(tmp_path))
    matches = feed.check_and_trigger(["completely unrelated technology xyz"])
    assert matches == []


def test_check_and_trigger_empty_tech_stack_short_circuits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[int] = []
    monkeypatch.setattr(
        requests, "get", lambda *_a, **_k: calls.append(1) or _FakeResponse(payload={})
    )
    feed = ThreatFeed(cache_path=_cache_path(tmp_path))
    assert feed.check_and_trigger([]) == []


def test_is_emergency_true_only_for_kev() -> None:
    kev = ThreatMatch(
        tech="widget", source="cisa_kev", identifier="CVE-1", title="t", is_known_exploited=True
    )
    edb = ThreatMatch(
        tech="widget", source="exploitdb", identifier="edb-1", title="t", is_known_exploited=False
    )
    assert is_emergency([edb]) is False
    assert is_emergency([kev, edb]) is True
    assert is_emergency([]) is False


def test_matches_to_dicts_round_trips_json_serializable() -> None:
    match = ThreatMatch(
        tech="widget",
        source="cisa_kev",
        identifier="CVE-1",
        title="t",
        is_known_exploited=True,
        url="https://example.com",
    )
    dicts = matches_to_dicts([match])
    assert json.loads(json.dumps(dicts)) == dicts
    assert dicts[0]["tech"] == "widget"


def test_stats_reports_counts_and_staleness(tmp_path: Path) -> None:
    path = _cache_path(tmp_path)
    feed = ThreatFeed(cache_path=path)
    feed._write_cache(
        {"fetched_at": time.time(), "kev": [{"a": 1}], "exploitdb": [{"b": 1}, {"c": 2}]}
    )
    stats = feed.stats()
    assert stats["kev_count"] == 1
    assert stats["exploitdb_count"] == 2
    assert stats["stale"] is False


def test_read_cache_handles_corrupt_file(tmp_path: Path) -> None:
    path = _cache_path(tmp_path)
    path.write_text("not valid json{{{")
    feed = ThreatFeed(cache_path=path)
    assert feed._read_cache() == {}
    assert feed.is_stale() is True
