"""ReAct engine: Thought -> Action -> Observation bookkeeping for tool-driven
scan loops, plus reactive payload mutation when a tool call looks blocked.

This does not run its own LLM reasoning loop — inside the Claude Code
backend, the ``claude`` CLI subprocess already is the agent doing
Thought/Action reasoning. ``ReActEngine`` is the supporting infrastructure
around that: a thread-safe transcript of steps (record_step/to_transcript),
a semantic-search-over-past-observations store (optional chromadb backing,
degrades to a no-op when the dependency isn't installed), and pattern-based
failure detection with a small set of deterministic WAF-bypass mutations
(analyze_and_mutate) that a plugin's tool dispatch can surface back to the
agent as extra tool-result context when a call fails.
"""

from __future__ import annotations

import logging
import re
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)

_OBSERVATION_COLLECTION = "strix_observations"
_OBSERVATION_TEXT_LIMIT = 4000


@dataclass
class ReActStep:
    thought: str
    action: str
    action_input: dict[str, Any]
    observation: str
    timestamp: float = field(default_factory=time.time)


@dataclass
class FailureSignal:
    kind: str  # "waf_block" | "rate_limit" | "auth_failure" | "timeout" | "generic_error"
    matched_text: str
    confidence: float


@dataclass
class MutationSuggestion:
    failure: FailureSignal
    action: str
    payload_key: str
    variants: list[dict[str, Any]]  # each: {"technique": str, "action_input": dict}


_FAILURE_PATTERNS: tuple[tuple[str, str, float], ...] = (
    (
        "waf_block",
        r"mod_security|modsecurity|access denied|request blocked|blocked by (the )?waf|"
        r"incapsula|akamai|forbidden by waf|cloudflare|406 not acceptable",
        0.9,
    ),
    ("rate_limit", r"\b429\b|too many requests|rate limit(ed)?", 0.85),
    (
        "auth_failure",
        r"\b401\b|\b403\b|unauthorized|invalid credentials|authentication failed",
        0.7,
    ),
    ("timeout", r"timed? ?out|connection reset|read timeout", 0.6),
    ("generic_error", r"\b500\b|internal server error|traceback|unhandled exception", 0.4),
)

_SQL_KEYWORDS = (
    "select", "union", "insert", "update", "delete", "where", "and", "or", "from", "drop",
)


def mutate_case_variation(payload: str) -> str:
    """aLtErNaTiNg case — defeats filters that lowercase-compare against a denylist."""
    return "".join(c.upper() if i % 2 == 0 else c.lower() for i, c in enumerate(payload))


def mutate_inline_comments(payload: str) -> str:
    """Split known SQL keywords with an inline comment (SEL/**/ECT) to defeat
    literal-keyword filters while most SQL parsers still execute it fine."""

    def split_keyword(match: re.Match[str]) -> str:
        word = match.group(0)
        mid = max(1, len(word) // 2)
        return word[:mid] + "/**/" + word[mid:]

    pattern = re.compile("|".join(_SQL_KEYWORDS), re.IGNORECASE)
    return pattern.sub(split_keyword, payload)


def mutate_url_encode(payload: str) -> str:
    return urllib.parse.quote(payload, safe="")


def mutate_double_encode(payload: str) -> str:
    return urllib.parse.quote(urllib.parse.quote(payload, safe=""), safe="")


def mutate_whitespace_to_tab(payload: str) -> str:
    """Some parsers accept tab/newline as statement whitespace where a naive
    filter only checks for the literal space character."""
    return payload.replace(" ", "\t")


_MUTATORS: tuple[tuple[str, Any], ...] = (
    ("case_variation", mutate_case_variation),
    ("inline_comments", mutate_inline_comments),
    ("url_encode", mutate_url_encode),
    ("double_encode", mutate_double_encode),
    ("whitespace_to_tab", mutate_whitespace_to_tab),
)


def _longest_string_field(action_input: dict[str, Any]) -> str | None:
    candidates = [(k, v) for k, v in action_input.items() if isinstance(v, str) and v]
    if not candidates:
        return None
    return max(candidates, key=lambda kv: len(kv[1]))[0]


def suggest_mutations(
    action_input: dict[str, Any], payload_key: str | None = None
) -> list[dict[str, Any]]:
    """Generate candidate WAF-bypass variants of ``action_input``'s payload field.

    Picks the longest string field as the payload unless ``payload_key`` is
    given explicitly. Returns one variant per mutation technique that
    actually changed the payload (a case-variation of an all-symbol payload
    is a no-op and is skipped).
    """
    key = payload_key or _longest_string_field(action_input)
    if key is None or key not in action_input:
        return []
    original = str(action_input[key])
    if not original:
        return []

    variants = []
    for technique, mutator in _MUTATORS:
        mutated = mutator(original)
        if mutated != original:
            variant_input = dict(action_input)
            variant_input[key] = mutated
            variants.append({"technique": technique, "action_input": variant_input})
    return variants


def detect_failure(observation: str) -> FailureSignal | None:
    """Pattern-match a tool's raw output against common block/error signatures.

    Ordered most-to-least specific so a WAF block (which often also contains
    a generic ``500``-adjacent string) classifies as ``waf_block`` rather
    than the catch-all ``generic_error``.
    """
    text = observation.lower()
    for kind, pattern, confidence in _FAILURE_PATTERNS:
        match = re.search(pattern, text)
        if match:
            return FailureSignal(kind=kind, matched_text=match.group(0), confidence=confidence)
    return None


def _build_observation_collection(persist_dir: Path | None) -> Any:
    try:
        import chromadb
    except ImportError:
        return None

    from strix.knowledge.rag_engine import HashingEmbeddingFunction

    client = (
        chromadb.EphemeralClient()
        if persist_dir is None
        else chromadb.PersistentClient(path=str(persist_dir.resolve()))
    )
    if persist_dir is not None:
        persist_dir.mkdir(parents=True, exist_ok=True)
    embedding_function: Any = HashingEmbeddingFunction()
    return client.get_or_create_collection(
        name=_OBSERVATION_COLLECTION, embedding_function=embedding_function
    )


class ReActEngine:
    """Thread-safe Thought/Action/Observation transcript with reactive mutation.

    One instance per scan (composed alongside ``ReportManager``/``ReportCollector``
    the same way the Claude Code backend scopes its other per-scan state).
    """

    def __init__(
        self, persist_dir: Path | None = None, *, persist_observations: bool = True
    ) -> None:
        self._lock = threading.Lock()
        self._history: list[ReActStep] = []
        self._collection = (
            _build_observation_collection(persist_dir) if persist_observations else None
        )

    def record_step(
        self, thought: str, action: str, action_input: dict[str, Any], observation: str
    ) -> ReActStep:
        step = ReActStep(
            thought=thought, action=action, action_input=dict(action_input), observation=observation
        )
        with self._lock:
            self._history.append(step)
            index = len(self._history) - 1

        if self._collection is not None:
            try:
                self._collection.upsert(
                    ids=[f"obs-{index}-{int(step.timestamp * 1000)}"],
                    documents=[observation[:_OBSERVATION_TEXT_LIMIT]],
                    metadatas=[{"action": action, "thought": thought[:500]}],
                )
            except Exception:
                logger.exception("Failed to persist ReAct observation")
        return step

    @property
    def history(self) -> list[ReActStep]:
        with self._lock:
            return list(self._history)

    def to_transcript(self, limit: int | None = None) -> str:
        steps = self.history
        if limit is not None:
            steps = steps[-limit:]
        blocks = [
            f"Thought: {s.thought}\nAction: {s.action}({s.action_input})\n"
            f"Observation: {s.observation}"
            for s in steps
        ]
        return "\n\n".join(blocks)

    def similar_past_observations(self, query: str, n_results: int = 3) -> list[str]:
        if self._collection is None:
            return []
        count = self._collection.count()
        if count == 0:
            return []
        results = self._collection.query(query_texts=[query], n_results=min(n_results, count))
        return list((results.get("documents") or [[]])[0])

    def analyze_and_mutate(
        self,
        action: str,
        action_input: dict[str, Any],
        observation: str,
        payload_key: str | None = None,
    ) -> MutationSuggestion | None:
        """Detect a block/failure in ``observation`` and, if found, suggest
        mutated retries of ``action_input``. Returns None when the
        observation doesn't look like a failure, or no payload field could
        be identified/mutated."""
        failure = detect_failure(observation)
        if failure is None:
            return None
        key = payload_key or _longest_string_field(action_input)
        if key is None:
            return None
        variants = suggest_mutations(action_input, payload_key=key)
        if not variants:
            return None
        return MutationSuggestion(
            failure=failure, action=action, payload_key=key, variants=variants
        )
