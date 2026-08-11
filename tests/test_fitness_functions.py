"""Tests for strix.evolution.fitness_functions (Group 5)."""

from __future__ import annotations

from strix.evolution.fitness_functions import (
    ProbeResult,
    combined_fitness,
    content_length_fitness,
    error_message_fitness,
    response_time_fitness,
    status_code_fitness,
)


def _result(**kwargs: object) -> ProbeResult:
    defaults = {
        "payload": "x", "status_code": 200, "response_time": 0.1,
        "content_length": 100, "body_excerpt": "ok",
    }
    defaults.update(kwargs)
    return ProbeResult(**defaults)  # type: ignore[arg-type]


# --- response_time_fitness --------------------------------------------------


def test_response_time_fitness_zero_for_no_delay() -> None:
    baseline = _result(response_time=0.1)
    result = _result(response_time=0.1)
    assert response_time_fitness(result, baseline) == 0.0


def test_response_time_fitness_scales_with_delay() -> None:
    baseline = _result(response_time=0.1)
    result = _result(response_time=2.1)  # 2.0s delta
    assert response_time_fitness(result, baseline, threshold=4.0) == 0.5


def test_response_time_fitness_capped_at_one() -> None:
    baseline = _result(response_time=0.1)
    result = _result(response_time=10.1)
    assert response_time_fitness(result, baseline, threshold=4.0) == 1.0


def test_response_time_fitness_zero_on_error() -> None:
    baseline = _result(response_time=0.1)
    result = _result(response_time=5.0, error="timeout")
    assert response_time_fitness(result, baseline) == 0.0


# --- error_message_fitness --------------------------------------------------


def test_error_message_fitness_zero_when_no_new_signature() -> None:
    baseline = _result(body_excerpt="all good")
    result = _result(body_excerpt="still all good")
    assert error_message_fitness(result, baseline) == 0.0


def test_error_message_fitness_detects_new_sql_error() -> None:
    baseline = _result(body_excerpt="all good")
    result = _result(body_excerpt="ORA-01756: quoted string not properly terminated")
    assert error_message_fitness(result, baseline) == 0.5


def test_error_message_fitness_ignores_signature_present_in_baseline_too() -> None:
    baseline = _result(body_excerpt="mysql_fetch debug info always shown")
    result = _result(body_excerpt="mysql_fetch debug info always shown")
    assert error_message_fitness(result, baseline) == 0.0


def test_error_message_fitness_capped_at_one_with_multiple_signatures() -> None:
    baseline = _result(body_excerpt="clean")
    result = _result(
        body_excerpt="sql syntax error, traceback (most recent call last), postgresql error"
    )
    assert error_message_fitness(result, baseline) == 1.0


# --- content_length_fitness --------------------------------------------------


def test_content_length_fitness_zero_below_min_delta() -> None:
    baseline = _result(content_length=100)
    result = _result(content_length=105)
    assert content_length_fitness(result, baseline, min_delta=20) == 0.0


def test_content_length_fitness_positive_above_min_delta() -> None:
    baseline = _result(content_length=100)
    result = _result(content_length=500)
    assert content_length_fitness(result, baseline, min_delta=20) > 0.0


# --- status_code_fitness ------------------------------------------------------


def test_status_code_fitness_zero_when_unchanged() -> None:
    baseline = _result(status_code=200)
    result = _result(status_code=200)
    assert status_code_fitness(result, baseline) == 0.0


def test_status_code_fitness_max_for_5xx() -> None:
    baseline = _result(status_code=200)
    result = _result(status_code=500)
    assert status_code_fitness(result, baseline) == 1.0


def test_status_code_fitness_partial_for_waf_block_codes() -> None:
    baseline = _result(status_code=200)
    for code in (403, 406, 429):
        assert status_code_fitness(_result(status_code=code), baseline) == 0.3


def test_status_code_fitness_generic_change() -> None:
    baseline = _result(status_code=200)
    result = _result(status_code=302)
    assert status_code_fitness(result, baseline) == 0.6


# --- combined_fitness ----------------------------------------------------------


def test_combined_fitness_zero_for_identical_baseline() -> None:
    baseline = _result()
    result = _result()
    assert combined_fitness(result, baseline) == 0.0


def test_combined_fitness_positive_for_strong_signal() -> None:
    baseline = _result(status_code=200, response_time=0.1, content_length=100, body_excerpt="ok")
    result = _result(
        status_code=500, response_time=5.0, content_length=900,
        body_excerpt="sql syntax error near line 1",
    )
    assert combined_fitness(result, baseline) > 0.5


def test_combined_fitness_custom_weights_change_score() -> None:
    baseline = _result(response_time=0.1)
    result = _result(response_time=4.1)  # only timing signal fires
    time_only = combined_fitness(result, baseline, weights={"response_time": 1.0})
    error_only = combined_fitness(result, baseline, weights={"error_message": 1.0})
    assert time_only > 0.0
    assert error_only == 0.0


def test_combined_fitness_zero_total_weight_returns_zero() -> None:
    baseline = _result()
    result = _result(status_code=500)
    assert combined_fitness(result, baseline, weights={"response_time": 0.0}) == 0.0
