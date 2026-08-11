"""The local model database: Strix's hardcoded VRAM recommendation table,
and the auto-select engine that turns *(discovered models, available VRAM,
scan context)* into one recommended model.

The table is transcribed verbatim from the Strix VRAM recommendation table
(see the backend's top-level docs) and is treated as the single source of
truth for "what should this VRAM class run" — auto-select never overrides it
with a heuristic guess, it only falls back within it (primary -> fallback ->
largest-fitting) when the table's own pick isn't installed.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

from rich.table import Table

from strix.backends.local_llm.vram_calculator import estimate_vram, fits_in, format_mb


if TYPE_CHECKING:
    from strix.backends.local_llm.discovery import DiscoveredModel, DiscoveryReport, ServiceInfo

logger = logging.getLogger(__name__)

@dataclass(frozen=True)
class VRAMClassRecommendation:
    vram_class_gb: int
    primary: str  # discovery-name match key, e.g. "qwen2.5:32b" / "qwen2.5-32b"
    primary_label: str
    quant: str
    estimated_vram_mb: int
    fallback: str
    fallback_label: str
    purpose: str


# Ordered ascending by VRAM class — recommend_model() picks the largest
# class the detected GPU(s) qualify for.
VRAM_RECOMMENDATION_TABLE: tuple[VRAMClassRecommendation, ...] = (
    VRAMClassRecommendation(
        vram_class_gb=8,
        primary="qwen2.5:7b", primary_label="Qwen 2.5 Instruct 7B",
        quant="Q4_K_M", estimated_vram_mb=5 * 1000,
        fallback="llama3.1:8b", fallback_label="Llama 3.1 8B Q4",
        purpose="Tool-use, recon, small scans",
    ),
    VRAMClassRecommendation(
        vram_class_gb=16,
        primary="qwen2.5:14b", primary_label="Qwen 2.5 Instruct 14B",
        quant="Q4_K_M", estimated_vram_mb=9 * 1000,
        fallback="deepseek-r1-distill-qwen:14b",
        fallback_label="DeepSeek-R1-Distill-Qwen 14B Q4",
        purpose="Standard scans, good reasoning",
    ),
    VRAMClassRecommendation(
        vram_class_gb=24,
        primary="qwen2.5:32b", primary_label="Qwen 2.5 Instruct 32B",
        quant="Q4_K_M", estimated_vram_mb=20 * 1000,
        fallback="deepseek-r1-distill-qwen:32b",
        fallback_label="DeepSeek-R1-Distill-Qwen 32B Q4",
        purpose="Sweet spot: 128k context, tool-use, code",
    ),
    VRAMClassRecommendation(
        vram_class_gb=32,
        primary="llama3.3:70b", primary_label="Llama 3.3 70B",
        quant="Q3_K_L", estimated_vram_mb=32 * 1000,
        fallback="qwen2.5:32b", fallback_label="Qwen 2.5 32B Q4 (huge context)",
        purpose="First usable 70B, but Q3",
    ),
    VRAMClassRecommendation(
        vram_class_gb=48,
        primary="qwen2.5:72b", primary_label="Qwen 2.5 72B",
        quant="Q4_K_M", estimated_vram_mb=45 * 1000,
        fallback="llama3.3:70b", fallback_label="Llama 3.3 70B Q4",
        purpose="Premium tool-use, near-unquantized",
    ),
    VRAMClassRecommendation(
        vram_class_gb=64,
        primary="qwen2.5:72b", primary_label="Qwen 2.5 72B (Q5)",
        quant="Q5_K_M", estimated_vram_mb=55 * 1000,
        fallback="llama3.3:70b", fallback_label="Llama 3.3 70B Q6",
        purpose="Best local quality, near cloud-level",
    ),
)

# The 24 GB row is explicitly called out as Strix's price/performance
# optimum ("Gold Standard") in the recommendation table this is built from.
GOLD_STANDARD_MODEL = "qwen2.5:32b"
GOLD_STANDARD_VRAM_CLASS_GB = 24

# Deep-mode floor: with >=24 GB usable, always prefer a >=32B model over a
# smaller loaded one, per the auto-select rules.
_DEEP_MODE_MIN_VRAM_CLASS_GB = 24
_DEEP_MODE_MIN_PARAMS_B = 32.0

# Auto-detected "special" variants — only the whitebox/code-review context is
# reliably auto-detectable from scan targets; the reasoning/exploit-chaining
# variant has no equally unambiguous automatic signal, so it stays
# --model-only (an explicit user request), per the source table's own
# "explicit user wish OR recognized context" wording.
ContextVariant = Literal["default", "coder"]
_VARIANT_NAME_SWAP = {
    "coder": lambda base_name: _swap_family_suffix(base_name, "-coder"),
}


def _swap_family_suffix(base_name: str, suffix: str) -> str:
    """``"qwen2.5:32b"`` -> ``"qwen2.5-coder:32b"``: insert the variant
    suffix right before the ``:<size>`` tag most local registries use."""
    if ":" in base_name:
        family, size = base_name.split(":", 1)
        return f"{family}{suffix}:{size}"
    return base_name + suffix


def classify_vram_tier(total_vram_gb: float) -> VRAMClassRecommendation | None:
    """The largest table row this GPU's total VRAM qualifies for, or
    ``None`` if it doesn't even reach the smallest (8 GB) class."""
    qualifying = [row for row in VRAM_RECOMMENDATION_TABLE if total_vram_gb >= row.vram_class_gb]
    if not qualifying:
        return None
    return max(qualifying, key=lambda row: row.vram_class_gb)


def _normalize(name: str) -> str:
    return name.lower().replace(" ", "").replace("_", "-")


def _matches(discovered_name: str, table_name: str) -> bool:
    a, b = _normalize(discovered_name), _normalize(table_name)
    return a == b or b in a or a in b


def _find_by_name(models: list[DiscoveredModel], table_name: str) -> DiscoveredModel | None:
    for m in models:
        if _matches(m.name, table_name):
            return m
    return None


def _param_count(model: DiscoveredModel) -> float:
    return estimate_vram(model).parameter_count_billion or 0.0


def _is_never_recommend(model: DiscoveredModel) -> bool:
    estimate = estimate_vram(model)
    params = estimate.parameter_count_billion or 0.0
    quant = (estimate.quant or "").upper().replace("_", "")
    if params >= 60 and quant.startswith("Q2"):
        return True
    return bool(28 <= params < 40 and quant.startswith("Q3"))


@dataclass
class ModelCandidate:
    model: DiscoveredModel
    estimated_vram_mb: int
    fits: bool
    is_recommended: bool  # matches a table primary or fallback entry (⭐)


@dataclass
class Recommendation:
    model: DiscoveredModel
    tier: VRAMClassRecommendation | None
    reason: str
    is_table_primary: bool
    is_table_fallback: bool


class NoSuitableModelError(RuntimeError):
    """No installed/loaded model fits the available VRAM. Carries the
    table's own suggestion so the CLI can print an actionable
    ``ollama pull ...`` instead of a bare failure."""

    def __init__(self, message: str, *, suggested_pull: str | None = None) -> None:
        super().__init__(message)
        self.suggested_pull = suggested_pull


def _service_for_model(report: DiscoveryReport, model: DiscoveredModel) -> ServiceInfo | None:
    return next((s for s in report.services if s.healthy and model in s.models), None)


def usable_vram_for(report: DiscoveryReport, model: DiscoveredModel) -> int:
    """The VRAM budget that actually governs whether ``model`` fits: a
    remote worker's own configured capacity if it has one, otherwise this
    host's local GPU (which is what every *local* service — and a worker
    with no ``vram_mb`` configured — implicitly shares)."""
    service = _service_for_model(report, model)
    if service is not None and service.usable_vram_mb is not None:
        return service.usable_vram_mb
    return report.gpu.usable_vram_mb


def _max_capacity_gb(report: DiscoveryReport) -> float:
    """The largest VRAM budget reachable from anywhere — local GPU or any
    healthy worker with a configured capacity — used to pick which table
    tier to aim for. A worker with unknown capacity (no ``vram_mb``
    configured) can't contribute here; only its already-loaded models are
    still usable (see the ``fitting`` filter below)."""
    best_gb = report.gpu.total_vram_mb / 1024
    for service in report.healthy_services:
        if service.total_vram_mb:
            best_gb = max(best_gb, service.total_vram_mb / 1024)
    return best_gb


def all_candidates(report: DiscoveryReport) -> list[ModelCandidate]:
    """Every discovered model, annotated with its VRAM estimate, whether it
    fits wherever it's actually served from (this host's GPU, or a remote
    worker's own), and whether it's one of the table's named picks —
    exactly what ``--list-local-models`` renders."""
    recommended_names = {
        _normalize(row.primary) for row in VRAM_RECOMMENDATION_TABLE
    } | {_normalize(row.fallback) for row in VRAM_RECOMMENDATION_TABLE}
    candidates = []
    for model in report.all_models:
        estimate = estimate_vram(model)
        usable = usable_vram_for(report, model)
        candidates.append(
            ModelCandidate(
                model=model,
                estimated_vram_mb=estimate.estimated_mb,
                fits=fits_in(model, usable) and not _is_never_recommend(model),
                is_recommended=_normalize(model.name) in recommended_names
                or any(_matches(model.name, n) for n in recommended_names),
            )
        )
    return candidates


def recommend_model(
    report: DiscoveryReport,
    *,
    scan_mode: str = "deep",
    variant: ContextVariant = "default",
) -> Recommendation:
    """Pick the model to run the scan with, per the auto-select rules:
    fits VRAM -> table primary (or its variant swap) -> table fallback ->
    largest fitting model, with a deep-mode >=32B floor and never a
    >90%-VRAM or known-bad quant/size combination (70B Q2, 32B Q3).

    "Fits VRAM" is judged against wherever a candidate is actually served
    from: this host's local GPU for a local service, or that specific
    worker's own configured capacity for a remote one (see
    :func:`usable_vram_for`) — a GPU-less VPS with a 24 GB home worker
    configured is not "no GPU detected", it's a 24 GB class machine.
    """
    if not report.gpu.has_gpu and not report.healthy_services:
        raise NoSuitableModelError(
            "No NVIDIA GPU detected on this machine, and no reachable inference service "
            "(local or remote). Either add a GPU, configure a remote worker (see "
            "local_llm.workers in ~/.strix/config.yaml or --remote-host), or point an "
            "already-running Ollama instance at a small model with --model."
        )

    total_gb = _max_capacity_gb(report)
    tier = classify_vram_tier(total_gb)
    if tier is None:
        smallest = VRAM_RECOMMENDATION_TABLE[0]
        capacity_note = (
            f"Only {total_gb:.0f} GB VRAM detected"
            if total_gb > 0
            else "No VRAM capacity is known (local GPU-less, and no worker has vram_mb "
            "configured)"
        )
        raise NoSuitableModelError(
            f"{capacity_note} — below Strix's smallest supported class "
            f"({smallest.vram_class_gb} GB). Install {smallest.primary_label} with: "
            f"ollama pull {smallest.primary}",
            suggested_pull=smallest.primary,
        )

    # Bare .gguf files on disk (source="file") are shown in --list-local-models
    # for visibility, but nothing here can actually serve one — that needs a
    # running engine pointed at it first (`ollama create`, launching
    # llama.cpp/vLLM/TabbyAPI against it, ...). Only models a live,
    # health-checked service already reports (base_url set) are selectable,
    # and each is judged against its *own* serving service's VRAM budget.
    fitting = [
        m
        for m in report.all_models
        if m.base_url and fits_in(m, usable_vram_for(report, m)) and not _is_never_recommend(m)
    ]
    if not fitting:
        raise NoSuitableModelError(
            f"You have ~{total_gb:.0f} GB of reachable VRAM ({tier.vram_class_gb} GB "
            f"class), but no installed/loaded model fits its serving service's usable "
            f"budget. Install {tier.primary_label} with: ollama pull {tier.primary}",
            suggested_pull=tier.primary,
        )

    deep_floor = (
        _DEEP_MODE_MIN_PARAMS_B
        if scan_mode == "deep" and tier.vram_class_gb >= _DEEP_MODE_MIN_VRAM_CLASS_GB
        else None
    )
    pool = fitting
    floor_note = ""
    if deep_floor is not None:
        big_enough = [m for m in fitting if _param_count(m) >= deep_floor]
        if big_enough:
            pool = big_enough
        else:
            floor_note = (
                f" (deep mode wants >={deep_floor:.0f}B, but nothing that size fits — "
                "using the best available instead)"
            )

    primary_name = tier.primary
    if variant != "default":
        primary_name = _VARIANT_NAME_SWAP[variant](tier.primary)
    match = _find_by_name(pool, primary_name)
    if match is not None:
        return Recommendation(
            model=match, tier=tier, is_table_primary=True, is_table_fallback=False,
            reason=(
                f"{tier.vram_class_gb} GB class primary recommendation: "
                f"{tier.purpose}{floor_note}"
            ),
        )

    match = _find_by_name(pool, tier.fallback)
    if match is not None:
        return Recommendation(
            model=match, tier=tier, is_table_primary=False, is_table_fallback=True,
            reason=(
                f"{tier.primary_label} not installed — using this class's documented "
                f"fallback.{floor_note}"
            ),
        )

    # Neither the table's primary nor its fallback is installed: pick the
    # largest available fitting model, preferring already-loaded ones (no
    # load time) among equally-sized candidates.
    best = max(pool, key=lambda m: (m.loaded, _param_count(m)))
    return Recommendation(
        model=best, tier=tier, is_table_primary=False, is_table_fallback=False,
        reason=(
            f"Neither {tier.primary_label} nor {tier.fallback_label} is installed — "
            f"using the largest fitting model found instead.{floor_note}"
        ),
    )


def print_model_table(console: Any, report: DiscoveryReport) -> None:
    """Renders ``--list-local-models``: every discovered model with its
    estimated VRAM use, whether it fits the detected GPU(s), whether it's
    already loaded, where it came from, and whether it's one of the Strix
    VRAM table's named recommendations (⭐)."""
    gpu = report.gpu
    if gpu.has_gpu:
        console.print(
            f"GPU: {format_mb(gpu.total_vram_mb)} total, {format_mb(gpu.usable_vram_mb)} "
            f"usable (via {gpu.source})"
        )
    else:
        console.print("[yellow]No GPU detected.[/]")

    candidates = all_candidates(report)
    if not candidates:
        console.print(
            "[dim]No models found. Start Ollama/llama.cpp/vLLM/TabbyAPI, or place .gguf "
            "files under ~/models, and re-run.[/]"
        )
        return

    table = Table(title="Local Models")
    table.add_column("Model")
    table.add_column("Params")
    table.add_column("Est. VRAM", justify="right")
    table.add_column("Fits")
    table.add_column("Loaded")
    table.add_column("Source")
    table.add_column("Strix Pick")

    for c in sorted(candidates, key=lambda c: c.estimated_vram_mb):
        estimate = estimate_vram(c.model)
        params = (
            f"{estimate.parameter_count_billion:.0f}B"
            if estimate.parameter_count_billion
            else "?"
        )
        table.add_row(
            c.model.name,
            params,
            format_mb(c.estimated_vram_mb) if c.estimated_vram_mb else "?",
            "✅" if c.fits else "❌",
            "✅" if c.model.loaded else "",
            c.model.source,
            "⭐" if c.is_recommended else "",
        )
    console.print(table)


__all__ = [
    "GOLD_STANDARD_MODEL",
    "GOLD_STANDARD_VRAM_CLASS_GB",
    "VRAM_RECOMMENDATION_TABLE",
    "ModelCandidate",
    "NoSuitableModelError",
    "Recommendation",
    "VRAMClassRecommendation",
    "all_candidates",
    "classify_vram_tier",
    "print_model_table",
    "recommend_model",
]
