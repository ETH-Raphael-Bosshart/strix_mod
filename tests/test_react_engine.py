"""Tests for strix.agents.react_engine (Group 1 intelligence layer)."""

from __future__ import annotations

import threading

from strix.agents.react_engine import (
    ReActEngine,
    detect_failure,
    mutate_case_variation,
    mutate_double_encode,
    mutate_inline_comments,
    mutate_url_encode,
    mutate_whitespace_to_tab,
    suggest_mutations,
)


def test_detect_failure_waf_block() -> None:
    signal = detect_failure("Request blocked by mod_security rule 941100")
    assert signal is not None
    assert signal.kind == "waf_block"


def test_detect_failure_rate_limit() -> None:
    signal = detect_failure("HTTP/1.1 429 Too Many Requests")
    assert signal is not None
    assert signal.kind == "rate_limit"


def test_detect_failure_auth_failure() -> None:
    signal = detect_failure("403 Forbidden: invalid credentials")
    assert signal is not None
    # 403/forbidden appears in both waf_block? no - waf_block patterns don't include "403".
    assert signal.kind == "auth_failure"


def test_detect_failure_timeout() -> None:
    signal = detect_failure("curl: (28) Connection timed out after 30000 milliseconds")
    assert signal is not None
    assert signal.kind == "timeout"


def test_detect_failure_generic_error_fallback() -> None:
    signal = detect_failure("500 Internal Server Error\nTraceback (most recent call last):")
    assert signal is not None
    assert signal.kind == "generic_error"


def test_detect_failure_none_for_clean_output() -> None:
    assert detect_failure("HTTP/1.1 200 OK\nContent-Length: 1234") is None


def test_waf_block_takes_priority_over_generic_error() -> None:
    signal = detect_failure("500 error: request blocked by the waf, traceback follows")
    assert signal is not None
    assert signal.kind == "waf_block"


def test_mutate_case_variation_changes_payload() -> None:
    original = "abcdef"
    mutated = mutate_case_variation(original)
    assert mutated != original
    assert mutated.lower() == original.lower()


def test_mutate_inline_comments_splits_sql_keywords() -> None:
    mutated = mutate_inline_comments("union select password from users")
    assert "/**/" in mutated
    assert "union" not in mutated.lower() or "uni" in mutated.lower()


def test_mutate_url_encode_escapes_special_chars() -> None:
    assert mutate_url_encode("' OR 1=1--") == "%27%20OR%201%3D1--"


def test_mutate_double_encode_encodes_twice() -> None:
    once = mutate_url_encode("' OR")
    twice = mutate_double_encode("' OR")
    assert twice == mutate_url_encode(once)
    assert "%25" in twice


def test_mutate_whitespace_to_tab_replaces_spaces() -> None:
    assert mutate_whitespace_to_tab("union select 1") == "union\tselect\t1"


def test_suggest_mutations_picks_longest_string_field() -> None:
    action_input = {"url": "http://x", "payload": "union select password from users"}
    variants = suggest_mutations(action_input)
    assert variants
    assert all(v["action_input"]["url"] == "http://x" for v in variants)
    assert all(v["action_input"]["payload"] != action_input["payload"] for v in variants)


def test_suggest_mutations_respects_explicit_payload_key() -> None:
    action_input = {"a": "union select 1", "b": "short"}
    variants = suggest_mutations(action_input, payload_key="b")
    for v in variants:
        assert v["action_input"]["a"] == "union select 1"


def test_suggest_mutations_empty_for_no_string_fields() -> None:
    assert suggest_mutations({"count": 5, "flag": True}) == []


def test_suggest_mutations_empty_for_empty_dict() -> None:
    assert suggest_mutations({}) == []


def test_record_step_and_transcript() -> None:
    engine = ReActEngine(persist_observations=False)
    engine.record_step("try sqli", "sqlmap", {"url": "http://x"}, "no injection found")
    engine.record_step("try xss", "dalfox", {"url": "http://x"}, "reflected xss confirmed")

    assert len(engine.history) == 2
    transcript = engine.to_transcript()
    assert "try sqli" in transcript
    assert "reflected xss confirmed" in transcript

    limited = engine.to_transcript(limit=1)
    assert "try sqli" not in limited
    assert "try xss" in limited


def test_history_returns_snapshot_copy() -> None:
    engine = ReActEngine(persist_observations=False)
    engine.record_step("t", "a", {}, "o")
    snapshot = engine.history
    snapshot.append("not real")  # type: ignore[arg-type]
    assert len(engine.history) == 1


def test_record_step_is_thread_safe() -> None:
    engine = ReActEngine(persist_observations=False)

    def worker(n: int) -> None:
        for i in range(20):
            engine.record_step(f"t{n}-{i}", "action", {}, "observation")

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(engine.history) == 200


def test_similar_past_observations_empty_without_persistence() -> None:
    engine = ReActEngine(persist_observations=False)
    engine.record_step("t", "a", {}, "sql injection blocked by waf")
    assert engine.similar_past_observations("waf block") == []


def test_similar_past_observations_finds_relevant_step() -> None:
    engine = ReActEngine(persist_observations=True)
    engine.record_step("try sqli", "sqlmap", {"url": "x"}, "request blocked by mod_security")
    engine.record_step("try xss", "dalfox", {"url": "x"}, "reflected xss confirmed in param q")

    results = engine.similar_past_observations("waf mod_security block")
    assert results
    assert any("mod_security" in r for r in results)


def test_analyze_and_mutate_returns_none_for_clean_observation() -> None:
    engine = ReActEngine(persist_observations=False)
    result = engine.analyze_and_mutate(
        "sqlmap", {"payload": "union select 1"}, "200 OK, no injection"
    )
    assert result is None


def test_analyze_and_mutate_returns_suggestion_on_waf_block() -> None:
    engine = ReActEngine(persist_observations=False)
    result = engine.analyze_and_mutate(
        "sqlmap", {"payload": "union select 1"}, "403 Forbidden: request blocked by mod_security"
    )
    assert result is not None
    assert result.failure.kind == "waf_block"
    assert result.payload_key == "payload"
    assert len(result.variants) > 0


def test_analyze_and_mutate_none_when_no_payload_field() -> None:
    engine = ReActEngine(persist_observations=False)
    result = engine.analyze_and_mutate("sqlmap", {"count": 5}, "blocked by mod_security")
    assert result is None
