"""Genetic algorithm for payload evolution: a population of payload variants
mutates and crosses over across generations toward higher fitness against a
caller-supplied evaluator (kept decoupled from HTTP so this module is fast
and fully unit-testable — ``strix.evolution.evolution_plugin`` supplies the
real HTTP-probing evaluator when this runs inside the sandbox).
"""

from __future__ import annotations

import random
import urllib.parse
from dataclasses import dataclass, field
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from collections.abc import Callable

    Evaluator = Callable[[str], float]


@dataclass
class Individual:
    payload: str
    fitness: float = 0.0


@dataclass
class EvolutionResult:
    best_payload: str
    best_fitness: float
    generations_run: int
    history: list[float] = field(default_factory=list)  # best fitness per generation
    converged_early: bool = False


# --- mutation operators ------------------------------------------------------

_SQL_KEYWORDS = ("select", "union", "and", "or", "insert", "update", "delete", "where")
_KEYWORD_SUBSTITUTIONS = {"select": "SeLeCt", "union": "UnIoN", " or ": " || ", " and ": " && "}
_WHITESPACE_REPLACEMENTS = ("\t", "\n", "/**/", "%20", "+")


def mutate_case(payload: str, rng: random.Random) -> str:
    if not payload:
        return payload
    idx = rng.randrange(len(payload))
    ch = payload[idx]
    swapped = ch.upper() if ch.islower() else ch.lower()
    return payload[:idx] + swapped + payload[idx + 1 :]


def mutate_encode_char(payload: str, rng: random.Random) -> str:
    if not payload:
        return payload
    idx = rng.randrange(len(payload))
    return payload[:idx] + urllib.parse.quote(payload[idx]) + payload[idx + 1 :]


def mutate_comment_injection(payload: str, rng: random.Random) -> str:
    lower = payload.lower()
    candidates = [kw for kw in _SQL_KEYWORDS if kw in lower]
    if not candidates:
        return payload
    keyword = rng.choice(candidates)
    idx = lower.index(keyword)
    mid = idx + max(1, len(keyword) // 2)
    return payload[:mid] + "/**/" + payload[mid:]


def mutate_whitespace(payload: str, rng: random.Random) -> str:
    if " " not in payload:
        return payload
    return payload.replace(" ", rng.choice(_WHITESPACE_REPLACEMENTS), 1)


def mutate_keyword_substitution(payload: str, rng: random.Random) -> str:  # noqa: ARG001
    lower = payload.lower()
    for original, replacement in _KEYWORD_SUBSTITUTIONS.items():
        if original in lower:
            idx = lower.index(original)
            return payload[:idx] + replacement + payload[idx + len(original) :]
    return payload


_MUTATORS = (
    mutate_case, mutate_encode_char, mutate_comment_injection,
    mutate_whitespace, mutate_keyword_substitution,
)


def mutate(payload: str, rate: float, rng: random.Random) -> str:
    result = payload
    for mutator in _MUTATORS:
        if rng.random() < rate:
            result = mutator(result, rng)
    return result


def crossover(parent_a: str, parent_b: str, rng: random.Random) -> str:
    """Single-point crossover, splicing at a random point within the
    shorter parent's length."""
    if not parent_a or not parent_b:
        return parent_a or parent_b
    shorter = min(len(parent_a), len(parent_b))
    point = rng.randrange(1, shorter + 1) if shorter > 1 else 1
    return parent_a[:point] + parent_b[point:]


class PayloadGeneticAlgorithm:
    """Evolves ``base_payload`` toward higher fitness over up to
    ``max_generations`` generations of a ``population_size``-strong pool,
    stopping early once ``fitness_threshold`` is reached."""

    def __init__(
        self,
        evaluator: Evaluator,
        population_size: int = 20,
        max_generations: int = 50,
        mutation_rate: float = 0.3,
        elite_count: int = 2,
        fitness_threshold: float = 0.95,
        rng: random.Random | None = None,
    ) -> None:
        self._evaluator = evaluator
        self._population_size = max(2, population_size)
        self._max_generations = max(0, max_generations)
        self._mutation_rate = mutation_rate
        self._elite_count = max(1, min(elite_count, self._population_size))
        self._fitness_threshold = fitness_threshold
        self._rng = rng or random.Random()  # noqa: S311 - fuzzing payload diversity, not crypto

    def _seed_population(self, base_payload: str) -> list[Individual]:
        population = [Individual(payload=base_payload)]
        population.extend(
            Individual(payload=mutate(base_payload, self._mutation_rate, self._rng))
            for _ in range(self._population_size - 1)
        )
        return population

    def _evaluate(self, population: list[Individual]) -> None:
        for individual in population:
            individual.fitness = self._evaluator(individual.payload)

    def _select_parent(self, population: list[Individual]) -> Individual:
        candidates = self._rng.sample(population, min(3, len(population)))
        return max(candidates, key=lambda i: i.fitness)

    def _next_generation(self, population: list[Individual]) -> list[Individual]:
        population.sort(key=lambda i: i.fitness, reverse=True)
        next_gen = [
            Individual(payload=i.payload, fitness=i.fitness)
            for i in population[: self._elite_count]
        ]
        while len(next_gen) < self._population_size:
            parent_a = self._select_parent(population)
            parent_b = self._select_parent(population)
            child_payload = crossover(parent_a.payload, parent_b.payload, self._rng)
            child_payload = mutate(child_payload, self._mutation_rate, self._rng)
            next_gen.append(Individual(payload=child_payload))
        return next_gen

    def run(self, base_payload: str) -> EvolutionResult:
        population = self._seed_population(base_payload)
        self._evaluate(population)
        best = max(population, key=lambda i: i.fitness)
        history = [best.fitness]

        for generation in range(1, self._max_generations + 1):
            if best.fitness >= self._fitness_threshold:
                return EvolutionResult(
                    best_payload=best.payload, best_fitness=best.fitness,
                    generations_run=generation - 1, history=history, converged_early=True,
                )
            population = self._next_generation(population)
            self._evaluate(population[self._elite_count :])  # elites already scored
            current_best = max(population, key=lambda i: i.fitness)
            if current_best.fitness > best.fitness:
                best = current_best
            history.append(best.fitness)

        return EvolutionResult(
            best_payload=best.payload, best_fitness=best.fitness,
            generations_run=self._max_generations, history=history, converged_early=False,
        )
