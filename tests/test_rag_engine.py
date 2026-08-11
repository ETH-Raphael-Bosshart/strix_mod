"""Tests for strix.knowledge.rag_engine (Group 1 intelligence layer)."""

from __future__ import annotations

import json
import sys
from typing import TYPE_CHECKING, Any

import pytest
import requests

from strix.knowledge.rag_engine import (
    HashingEmbeddingFunction,
    KnowledgeSource,
    KnowledgeUnavailableError,
    RAGEngine,
    load_exploitdb,
    load_hackerone_export,
    load_nvd_cves,
    load_owasp_cheatsheets,
    seed_corpus,
)


if TYPE_CHECKING:
    from pathlib import Path


class _FakeResponse:
    def __init__(self, status_code: int, payload: Any = None, text: str = "") -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = text

    def json(self) -> Any:
        return self._payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"status {self.status_code}")


def test_hashing_embedding_is_deterministic_and_normalized() -> None:
    ef = HashingEmbeddingFunction()
    v1 = ef(["sql injection union select"])[0]
    v2 = ef(["sql injection union select"])[0]
    assert v1 == v2
    assert len(v1) == ef._DIM
    norm = sum(x * x for x in v1) ** 0.5
    assert norm == pytest.approx(1.0, abs=1e-6)


def test_hashing_embedding_differs_for_different_text() -> None:
    ef = HashingEmbeddingFunction()
    v1 = ef(["sql injection"])[0]
    v2 = ef(["cross site scripting"])[0]
    assert v1 != v2


def test_embed_query_matches_call() -> None:
    ef = HashingEmbeddingFunction()
    assert ef.embed_query(["xss payload"]) == ef(["xss payload"])


def test_seed_corpus_has_unique_ids_and_content() -> None:
    entries = seed_corpus()
    assert len(entries) > 10
    ids = [e.id for e in entries]
    assert len(ids) == len(set(ids))
    assert all(e.source == "seed" for e in entries)
    assert all(e.text for e in entries)


def test_engine_auto_seeds_on_first_use(tmp_path: Path) -> None:
    engine = RAGEngine(persist_dir=tmp_path / "chroma")
    assert engine.stats()["documents"] == len(seed_corpus())


def test_get_context_returns_relevant_block(tmp_path: Path) -> None:
    engine = RAGEngine(persist_dir=tmp_path / "chroma")
    context = engine.get_context(tech_stack=["mysql", "php"], finding_type="sql injection")
    assert context
    assert "SQL" in context.upper()


def test_get_context_empty_when_collection_empty(tmp_path: Path) -> None:
    engine = RAGEngine(persist_dir=tmp_path / "chroma", auto_seed=False)
    assert engine.get_context(tech_stack=["php"], finding_type="xss") == ""


def test_ingest_adds_retrievable_custom_source(tmp_path: Path) -> None:
    engine = RAGEngine(persist_dir=tmp_path / "chroma", auto_seed=False)
    custom = KnowledgeSource(
        id="custom-1",
        title="Custom Finding",
        text="a very specific niche vulnerability in acme widget framework",
        source="seed",
        tags=["acme"],
    )
    added = engine.ingest([custom])
    assert added == 1
    assert engine.stats()["documents"] == 1
    context = engine.get_context(tech_stack=["acme widget framework"], finding_type="niche")
    assert "Custom Finding" in context


def test_ingest_empty_list_is_noop(tmp_path: Path) -> None:
    engine = RAGEngine(persist_dir=tmp_path / "chroma", auto_seed=False)
    assert engine.ingest([]) == 0
    assert engine.stats()["documents"] == 0


def test_is_available_true_when_chromadb_installed() -> None:
    assert RAGEngine.is_available() is True


def test_chroma_client_raises_clear_error_without_chromadb(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "chromadb", None)
    with pytest.raises(KnowledgeUnavailableError, match="knowledge"):
        RAGEngine(persist_dir=tmp_path / "chroma")


def test_load_owasp_cheatsheets_builds_sources(monkeypatch: pytest.MonkeyPatch) -> None:
    listing = [
        {"name": "SQL_Injection_Prevention_Cheat_Sheet.md", "download_url": "https://raw/x.md"},
        {"name": "not_a_cheatsheet.png", "download_url": "https://raw/y.png"},
    ]

    def fake_get(url: str, **_kwargs: Any) -> _FakeResponse:
        if url.endswith("/cheatsheets"):
            return _FakeResponse(200, listing)
        return _FakeResponse(200, text="# SQL Injection Prevention\ncontent here")

    monkeypatch.setattr(requests, "get", fake_get)
    sources = load_owasp_cheatsheets(limit=10)

    assert len(sources) == 1
    assert sources[0].source == "owasp"
    assert "SQL Injection Prevention" in sources[0].title
    assert "content here" in sources[0].text
    assert sources[0].url.startswith("https://cheatsheetseries.owasp.org/")


def test_load_nvd_cves_parses_descriptions_and_severity(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2024-0001",
                    "descriptions": [{"lang": "en", "value": "A critical RCE in widget."}],
                    "metrics": {
                        "cvssMetricV31": [{"cvssData": {"baseSeverity": "CRITICAL"}}]
                    },
                }
            },
            {
                "cve": {
                    "id": "",
                    "descriptions": [{"lang": "en", "value": "should be skipped"}],
                }
            },
        ]
    }
    monkeypatch.setattr(requests, "get", lambda *_a, **_k: _FakeResponse(200, payload))
    sources = load_nvd_cves("widget")

    assert len(sources) == 1
    assert sources[0].id == "cve-CVE-2024-0001"
    assert "CRITICAL" in sources[0].title
    assert sources[0].url == "https://nvd.nist.gov/vuln/detail/CVE-2024-0001"


def test_load_exploitdb_parses_csv(monkeypatch: pytest.MonkeyPatch) -> None:
    csv_text = (
        "id,file,description,date,author,type,platform,port\n"
        '1,exploits/x.py,"Widget App 1.0 - Remote Code Execution",2024-01-01,'
        "researcher,remote,php,80\n"
    )
    monkeypatch.setattr(requests, "get", lambda *_a, **_k: _FakeResponse(200, text=csv_text))
    sources = load_exploitdb(limit=10)

    assert len(sources) == 1
    assert sources[0].id == "exploitdb-1"
    assert "Widget App" in sources[0].title
    assert sources[0].url == "https://www.exploit-db.com/exploits/1"


def test_load_exploitdb_respects_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    rows = "\n".join(
        f'{i},exploits/x{i}.py,"App {i} RCE",2024-01-01,r,remote,linux,80' for i in range(5)
    )
    csv_text = "id,file,description,date,author,type,platform,port\n" + rows + "\n"
    monkeypatch.setattr(requests, "get", lambda *_a, **_k: _FakeResponse(200, text=csv_text))
    sources = load_exploitdb(limit=2)
    assert len(sources) == 2


def test_load_hackerone_export_reads_jsonl(tmp_path: Path) -> None:
    export = tmp_path / "h1.jsonl"
    export.write_text(
        "\n".join(
            [
                json.dumps({"id": "111", "title": "XSS in profile", "summary": "stored xss"}),
                json.dumps({"id": "", "title": "skipped, no id", "summary": "x"}),
                "",
            ]
        )
    )
    sources = load_hackerone_export(export)
    assert len(sources) == 1
    assert sources[0].id == "hackerone-111"
    assert sources[0].url == "https://hackerone.com/reports/111"


def test_refresh_from_network_aggregates_per_source_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = RAGEngine(persist_dir=tmp_path / "chroma", auto_seed=False)

    def fake_owasp(*_a: Any, **_k: Any) -> list[KnowledgeSource]:
        return [KnowledgeSource(id="o1", title="t", text="owasp content", source="owasp")]

    def fake_exploitdb(*_a: Any, **_k: Any) -> list[KnowledgeSource]:
        return []

    def fake_cve(_keyword: str) -> list[KnowledgeSource]:
        raise RuntimeError("NVD is down")

    monkeypatch.setattr("strix.knowledge.rag_engine.load_owasp_cheatsheets", fake_owasp)
    monkeypatch.setattr("strix.knowledge.rag_engine.load_exploitdb", fake_exploitdb)
    monkeypatch.setattr("strix.knowledge.rag_engine.load_nvd_cves", fake_cve)

    counts = engine.refresh_from_network()

    assert counts == {"owasp": 1, "exploitdb": 0, "cve": 0}
    assert engine.stats()["documents"] == 1
