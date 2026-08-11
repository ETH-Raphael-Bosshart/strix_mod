"""Fitness functions for payload evolution: score a probe result against a
baseline (benign-input) response using the four classic blind-injection
detection signals, then combine them into one weighted score.

Everything here is pure and deterministic given a ``ProbeResult`` pair — no
network I/O. ``strix.plugins.ai_redteam``-style plugins do the actual HTTP
probing (inside the sandbox); these functions just score what came back.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class ProbeResult:
    """What a single payload probe against a target produced."""

    payload: str
    status_code: int
    response_time: float  # seconds
    content_length: int
    body_excerpt: str = ""
    error: str = ""  # set instead of the above if the request itself failed


_ERROR_SIGNATURES = [
    "sql syntax", "mysql_fetch", "ora-01756", "unclosed quotation mark",
    "you have an error in your sql syntax", "warning: mysql", "postgresql error",
    "odbc sql server driver", "microsoft ole db provider", "sqlite3.operationalerror",
    "traceback (most recent call last)", "unhandled exception",
]

_DEFAULT_WEIGHTS = {
    "response_time": 0.25,
    "error_message": 0.35,
    "content_length": 0.2,
    "status_code": 0.2,
}


def response_time_fitness(
    result: ProbeResult, baseline: ProbeResult, threshold: float = 4.0
) -> float:
    """Time-based blind detection: a payload that measurably delays the
    response (a working SLEEP()/pg_sleep()/WAITFOR) scores higher, capped
    at 1.0 once the delay exceeds ``threshold`` seconds beyond baseline."""
    if result.error:
        return 0.0
    delta = result.response_time - baseline.response_time
    if delta <= 0:
        return 0.0
    return min(1.0, delta / threshold)


def error_message_fitness(result: ProbeResult, baseline: ProbeResult) -> float:
    """Error-based detection: a payload that surfaces a DB/stack-trace error
    the baseline response didn't show is strong signal of unsanitized
    injection reaching the query/interpreter."""
    if result.error:
        return 0.0
    body = result.body_excerpt.lower()
    baseline_body = baseline.body_excerpt.lower()
    hits = sum(1 for sig in _ERROR_SIGNATURES if sig in body and sig not in baseline_body)
    return min(1.0, hits / 2)  # 2+ distinct new error signatures = max score


def content_length_fitness(
    result: ProbeResult, baseline: ProbeResult, min_delta: int = 20
) -> float:
    """Boolean-based blind detection: a response length that differs
    meaningfully from baseline suggests a conditional (TRUE/FALSE
    injection) branch evaluated differently than normal."""
    if result.error:
        return 0.0
    delta = abs(result.content_length - baseline.content_length)
    if delta < min_delta:
        return 0.0
    return min(1.0, delta / (baseline.content_length + min_delta))


def status_code_fitness(result: ProbeResult, baseline: ProbeResult) -> float:
    """A status code that differs from baseline is a distinguishing signal —
    weighted by how useful the difference is: a 5xx (we broke something
    server-side) outranks a 403/406/429 (we got blocked, still informative
    but less actionable than a working exploit) which outranks any other
    change."""
    if result.error:
        return 0.0
    if result.status_code == baseline.status_code:
        return 0.0
    if 500 <= result.status_code < 600:
        return 1.0
    if result.status_code in (403, 406, 429):
        return 0.3
    return 0.6


def combined_fitness(
    result: ProbeResult, baseline: ProbeResult, weights: dict[str, float] | None = None
) -> float:
    """Weighted combination of all four signals, normalized so the weights
    don't need to sum to 1."""
    weights = weights or _DEFAULT_WEIGHTS
    scores = {
        "response_time": response_time_fitness(result, baseline),
        "error_message": error_message_fitness(result, baseline),
        "content_length": content_length_fitness(result, baseline),
        "status_code": status_code_fitness(result, baseline),
    }
    total_weight = sum(weights.get(k, 0.0) for k in scores)
    if total_weight <= 0:
        return 0.0
    return sum(scores[k] * weights.get(k, 0.0) for k in scores) / total_weight
