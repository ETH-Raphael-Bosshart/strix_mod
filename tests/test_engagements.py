"""Tests for strix.dashboard.engagements."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from strix.dashboard.engagements import (
    Engagement,
    add_engagement,
    get_engagement,
    load_engagements,
    remove_engagement,
    save_engagements,
)


if TYPE_CHECKING:
    from pathlib import Path


def _store(tmp_path: Path) -> Path:
    return tmp_path / "engagements.json"


def test_load_engagements_empty_without_file(tmp_path: Path) -> None:
    assert load_engagements(_store(tmp_path)) == []


def test_add_and_load_engagement(tmp_path: Path) -> None:
    store = _store(tmp_path)
    add_engagement(Engagement(name="acme", allowed_cidr="10.20.0.0/16"), store)

    loaded = load_engagements(store)
    assert len(loaded) == 1
    assert loaded[0].name == "acme"
    assert loaded[0].allowed_cidr == "10.20.0.0/16"


def test_add_engagement_rejects_duplicate_name(tmp_path: Path) -> None:
    store = _store(tmp_path)
    add_engagement(Engagement(name="acme"), store)
    with pytest.raises(ValueError, match="already exists"):
        add_engagement(Engagement(name="acme"), store)


def test_remove_engagement_returns_true_on_success(tmp_path: Path) -> None:
    store = _store(tmp_path)
    add_engagement(Engagement(name="acme"), store)
    assert remove_engagement("acme", store) is True
    assert load_engagements(store) == []


def test_remove_engagement_returns_false_when_missing(tmp_path: Path) -> None:
    store = _store(tmp_path)
    assert remove_engagement("nonexistent", store) is False


def test_get_engagement_returns_none_when_missing(tmp_path: Path) -> None:
    assert get_engagement("nonexistent", _store(tmp_path)) is None


def test_get_engagement_finds_by_name(tmp_path: Path) -> None:
    store = _store(tmp_path)
    add_engagement(Engagement(name="acme", notes="prod pentest"), store)
    found = get_engagement("acme", store)
    assert found is not None
    assert found.notes == "prod pentest"


def test_save_engagements_overwrites_file(tmp_path: Path) -> None:
    store = _store(tmp_path)
    add_engagement(Engagement(name="a"), store)
    save_engagements([Engagement(name="b")], store)
    names = [e.name for e in load_engagements(store)]
    assert names == ["b"]


def test_load_engagements_handles_corrupt_file(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.write_text("not json{{{")
    assert load_engagements(store) == []


def test_engagement_created_at_auto_populated() -> None:
    engagement = Engagement(name="acme")
    assert engagement.created_at  # non-empty ISO timestamp
