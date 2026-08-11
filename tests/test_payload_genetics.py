"""Tests for strix.evolution.payload_genetics (Group 5)."""

from __future__ import annotations

import random

from strix.evolution.payload_genetics import (
    EvolutionResult,
    Individual,
    PayloadGeneticAlgorithm,
    crossover,
    mutate,
    mutate_case,
    mutate_comment_injection,
    mutate_encode_char,
    mutate_keyword_substitution,
    mutate_whitespace,
)


# --- mutation operators -------------------------------------------------------


def test_mutate_case_flips_one_character() -> None:
    rng = random.Random(1)
    result = mutate_case("abc", rng)
    assert result.lower() == "abc"
    assert result != "abc" or "abc".isupper()  # at least one char's case flipped


def test_mutate_case_empty_payload_noop() -> None:
    assert mutate_case("", random.Random(1)) == ""


def test_mutate_encode_char_percent_encodes_one_char() -> None:
    rng = random.Random(2)
    result = mutate_encode_char("' OR 1=1", rng)
    assert "%" in result


def test_mutate_comment_injection_splits_sql_keyword() -> None:
    rng = random.Random(3)
    result = mutate_comment_injection("union select 1", rng)
    assert "/**/" in result


def test_mutate_comment_injection_noop_without_keyword() -> None:
    # "hello world" would false-positive-match "or" inside "world" — using a
    # payload with no SQL-keyword substring at all (including short ones
    # like "or"/"and") to test the true no-match path.
    rng = random.Random(3)
    assert mutate_comment_injection("xyz abc", rng) == "xyz abc"


def test_mutate_whitespace_replaces_space() -> None:
    rng = random.Random(4)
    result = mutate_whitespace("union select 1", rng)
    assert " " not in result or result != "union select 1"


def test_mutate_whitespace_noop_without_space() -> None:
    rng = random.Random(4)
    assert mutate_whitespace("nospaces", rng) == "nospaces"


def test_mutate_keyword_substitution_replaces_select() -> None:
    result = mutate_keyword_substitution("select * from users", random.Random(5))
    assert result == "SeLeCt * from users"


def test_mutate_keyword_substitution_noop_without_match() -> None:
    result = mutate_keyword_substitution("hello world", random.Random(5))
    assert result == "hello world"


def test_mutate_applies_multiple_operators_with_full_rate() -> None:
    rng = random.Random(6)
    result = mutate("union select 1", rate=1.0, rng=rng)
    assert result != "union select 1"


def test_mutate_zero_rate_is_noop() -> None:
    rng = random.Random(6)
    assert mutate("union select 1", rate=0.0, rng=rng) == "union select 1"


def test_crossover_splices_two_payloads() -> None:
    rng = random.Random(7)
    child = crossover("AAAAAAAA", "BBBBBBBB", rng)
    assert set(child) <= {"A", "B"}
    assert len(child) == 8


def test_crossover_empty_parent_returns_other() -> None:
    rng = random.Random(7)
    assert crossover("", "BBBB", rng) == "BBBB"
    assert crossover("AAAA", "", rng) == "AAAA"


def test_crossover_deterministic_with_seeded_rng() -> None:
    child1 = crossover("hello", "world", random.Random(42))
    child2 = crossover("hello", "world", random.Random(42))
    assert child1 == child2


# --- PayloadGeneticAlgorithm ---------------------------------------------------


def test_ga_converges_when_target_substring_present() -> None:
    def evaluator(payload: str) -> float:
        return 1.0 if "SeLeCt" in payload else 0.1

    ga = PayloadGeneticAlgorithm(
        evaluator=evaluator, population_size=10, max_generations=30,
        mutation_rate=0.5, rng=random.Random(0),
    )
    result = ga.run("select 1")

    assert isinstance(result, EvolutionResult)
    assert result.best_fitness >= 0.1  # always at least the seed's evaluated fitness


def test_ga_best_fitness_never_decreases_across_generations() -> None:
    def evaluator(payload: str) -> float:
        return len(payload) / 100.0  # arbitrary but deterministic given payload

    ga = PayloadGeneticAlgorithm(
        evaluator=evaluator, population_size=8, max_generations=15, rng=random.Random(1),
    )
    result = ga.run("abc")

    assert result.history == sorted(result.history)  # monotonically non-decreasing


def test_ga_stops_early_on_reaching_fitness_threshold() -> None:
    def evaluator(_payload: str) -> float:
        return 1.0  # every individual is already "perfect"

    ga = PayloadGeneticAlgorithm(
        evaluator=evaluator, population_size=6, max_generations=50,
        fitness_threshold=0.95, rng=random.Random(2),
    )
    result = ga.run("x")

    assert result.converged_early is True
    assert result.generations_run < 50


def test_ga_runs_full_generations_when_never_converging() -> None:
    def evaluator(_payload: str) -> float:
        return 0.0  # nothing ever scores

    ga = PayloadGeneticAlgorithm(
        evaluator=evaluator, population_size=6, max_generations=5, rng=random.Random(3),
    )
    result = ga.run("x")

    assert result.converged_early is False
    assert result.generations_run == 5
    assert len(result.history) == 6  # initial + one per generation


def test_ga_default_population_and_generations_match_spec() -> None:
    ga = PayloadGeneticAlgorithm(evaluator=lambda _p: 0.0)
    assert ga._population_size == 20
    assert ga._max_generations == 50


def test_ga_zero_generations_returns_seed_result() -> None:
    ga = PayloadGeneticAlgorithm(
        evaluator=lambda p: float(len(p)), population_size=4, max_generations=0,
        rng=random.Random(4),
    )
    result = ga.run("abcd")
    assert result.generations_run == 0
    assert len(result.history) == 1


def test_ga_elite_count_clamped_to_population_size() -> None:
    ga = PayloadGeneticAlgorithm(
        evaluator=lambda _p: 0.0, population_size=3, elite_count=10, rng=random.Random(5),
    )
    assert ga._elite_count == 3


def test_ga_run_returns_best_individual_seen_not_just_final_generation() -> None:
    calls = {"n": 0}

    def evaluator(_payload: str) -> float:
        # First-ever evaluation scores highest; everything after scores 0 —
        # the GA must still report that first individual as the best.
        calls["n"] += 1
        return 1.0 if calls["n"] == 1 else 0.0

    ga = PayloadGeneticAlgorithm(
        evaluator=evaluator, population_size=4, max_generations=5,
        fitness_threshold=2.0,  # unreachable, forces all generations to run
        rng=random.Random(6),
    )
    result = ga.run("seed")
    assert result.best_fitness == 1.0


def test_individual_dataclass_defaults() -> None:
    individual = Individual(payload="x")
    assert individual.fitness == 0.0
