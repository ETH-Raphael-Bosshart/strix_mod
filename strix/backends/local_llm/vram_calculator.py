"""VRAM estimation for a discovered model.

Three estimation strategies, tried in order of decreasing confidence:

1. **Known-model lookup** — the same family/size/quant combinations that
   appear in the Strix VRAM recommendation table
   (:mod:`strix.backends.local_llm.model_registry`) have measured, not
   guessed, VRAM figures hardcoded here as anchor points.
2. **File-size-based** — when the source reports an actual size on disk
   (Ollama's ``/api/tags``, or a bare ``.gguf`` file's stat size), VRAM is
   estimated as ``size * 1.15`` (GGUF's own runtime overhead over its
   on-disk size).
3. **Formula-based** — for a model that is neither a known anchor nor has a
   known size, the parameter count is parsed from its name (``32b``,
   ``8x7b`` for MoE, ...) and combined with a parsed quantization level's
   approximate bits-per-weight.

Every estimate is deliberately rounded *up* — the cost of underestimating
(the model loads, then OOMs mid-scan on KV-cache growth) is much worse than
the cost of overestimating (a model that would have technically fit is
skipped in favor of a slightly smaller one).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from strix.backends.local_llm.discovery import DiscoveredModel

_MB = 1024 * 1024

# GGUF's in-VRAM footprint over its on-disk file size (weights are mapped
# ~1:1, plus compute buffers/alignment padding).
_GGUF_RUNTIME_OVERHEAD = 1.15

# Approximate bits-per-weight for llama.cpp's quantization schemes. These are
# well-known community-measured averages (k-quants aren't uniform-width, so
# "Q4_K_M" is itself already an average over per-tensor quant choices) — good
# enough for a conservative estimate, not a promise of exact byte counts.
_QUANT_BITS_PER_WEIGHT: dict[str, float] = {
    "FP32": 32.0,
    "F32": 32.0,
    "FP16": 16.0,
    "F16": 16.0,
    "BF16": 16.0,
    "Q8_0": 8.5,
    "Q8": 8.5,
    "Q6_K": 6.6,
    "Q6": 6.6,
    "Q5_K_M": 5.7,
    "Q5_K_S": 5.5,
    "Q5_0": 5.5,
    "Q5_1": 6.0,
    "Q5": 5.7,
    "Q4_K_M": 4.9,
    "Q4_K_S": 4.6,
    "Q4_0": 4.5,
    "Q4_1": 5.0,
    "Q4": 4.9,
    "Q3_K_L": 4.0,
    "Q3_K_M": 3.9,
    "Q3_K_S": 3.6,
    "Q3": 3.9,
    "Q2_K": 3.0,
    "Q2": 3.0,
    "IQ4_XS": 4.3,
    "IQ3_XS": 3.3,
    "IQ2_XS": 2.4,
}
# Longest/most specific keys first so "Q4_K_M" matches before the bare "Q4"
# fallback does.
_QUANT_KEYS_BY_SPECIFICITY = sorted(
    _QUANT_BITS_PER_WEIGHT, key=len, reverse=True
)

_DEFAULT_QUANT_BITS = _QUANT_BITS_PER_WEIGHT["Q4_K_M"]  # most common local default

# Known (family/size, quant) -> measured VRAM anchor points, transcribed from
# the Strix VRAM recommendation table's "Geschätzter VRAM" column (~X GB),
# plus a few extra quant variants for the same families (e.g. Q5/Q8 of the
# 32B) that show up as "loaded model is preferred over the theoretical
# ideal" candidates. Deliberately in decimal-GB MB (*1000, not *1024): the
# table's own figures are approximate, and published GGUF file sizes for
# these exact quants (e.g. Qwen2.5-32B-Instruct-Q4_K_M.gguf is ~19.9 GB on
# disk) land much closer to the decimal reading than the binary one. Keys
# are lowercase, whitespace/`-`-insensitive substrings matched against the
# model's normalized name.
_KNOWN_MODEL_VRAM_MB: dict[str, dict[str, int]] = {
    "qwen2.5:7b": {"Q4_K_M": 5 * 1000, "Q8_0": 8 * 1000},
    "qwen2.5:14b": {"Q4_K_M": 9 * 1000, "Q8_0": 16 * 1000},
    "qwen2.5:32b": {"Q4_K_M": 20 * 1000, "Q5_K_M": 24 * 1000, "Q8_0": 35 * 1000},
    "qwen2.5:72b": {"Q4_K_M": 45 * 1000, "Q5_K_M": 55 * 1000},
    "qwen2.5-coder:7b": {"Q4_K_M": 5 * 1000},
    "qwen2.5-coder:14b": {"Q4_K_M": 9 * 1000},
    "qwen2.5-coder:32b": {"Q4_K_M": 20 * 1000},
    "llama3.1:8b": {"Q4_K_M": 5 * 1000},
    "llama3.3:70b": {"Q3_K_L": 32 * 1000, "Q4_K_M": 42 * 1000, "Q6_K": 55 * 1000},
    "deepseek-r1-distill-qwen:14b": {"Q4_K_M": 9 * 1000},
    "deepseek-r1-distill-qwen:32b": {"Q4_K_M": 20 * 1000},
    "mistral:7b": {"Q4_K_M": 5 * 1000},
}


def _normalize(name: str) -> str:
    """``"Qwen2.5-32B-Instruct-Q4_K_M.gguf"`` and ``"qwen2.5:32b"`` should
    both key into the same table entry — strip the noise both forms carry
    and keep only the family+size signal."""
    lowered = re.sub(r"\.gguf$", "", name.lower())
    return re.sub(r"[\s_]+", "-", lowered)


_PARAM_COUNT_RE = re.compile(r"(\d+)x(\d+(?:\.\d+)?)b\b")  # MoE: "8x7b" -> 8 experts * 7B
_PARAM_COUNT_SIMPLE_RE = re.compile(r"(\d+(?:\.\d+)?)b\b")  # dense: "32b"


def parse_parameter_count_billion(name: str) -> float | None:
    """Best-effort parameter count (in billions) parsed out of a model name.

    MoE names like ``8x7b`` are summed to their total parameter count (all
    experts must be resident in VRAM even though only a subset is active per
    token) — that total, not the active-parameter count, is what determines
    whether the model fits.
    """
    lowered = name.lower()
    moe = _PARAM_COUNT_RE.search(lowered)
    if moe:
        experts, size = moe.groups()
        return float(experts) * float(size)
    simple = _PARAM_COUNT_SIMPLE_RE.search(lowered)
    if simple:
        return float(simple.group(1))
    return None


def parse_quant(name: str) -> str | None:
    """Best-effort quantization tag parsed out of a model/file name."""
    upper = name.upper()
    for key in _QUANT_KEYS_BY_SPECIFICITY:
        if key in upper:
            return key
    return None


def _known_lookup(name: str, quant: str | None) -> int | None:
    normalized = _normalize(name)
    for key, quant_map in _KNOWN_MODEL_VRAM_MB.items():
        if key not in normalized:
            continue
        if quant and quant in quant_map:
            return quant_map[quant]
        # No quant on the model name (or an unlisted one for this family) —
        # fall back to that family's Q4_K_M anchor, the default local quant,
        # rather than refusing to estimate at all.
        if "Q4_K_M" in quant_map:
            return quant_map["Q4_K_M"]
        return next(iter(quant_map.values()))
    return None


@dataclass
class VRAMEstimate:
    estimated_mb: int
    method: str  # "known" | "file_size" | "formula" | "unknown"
    parameter_count_billion: float | None = None
    quant: str | None = None


def estimate_vram(model: DiscoveredModel) -> VRAMEstimate:
    quant = model.quantization or parse_quant(model.name)
    param_count = None
    if model.parameter_size:
        param_count = parse_parameter_count_billion(f"{model.parameter_size}b")
    if param_count is None:
        param_count = parse_parameter_count_billion(model.name)

    known = _known_lookup(model.name, quant)
    if known is not None:
        return VRAMEstimate(
            estimated_mb=known, method="known", parameter_count_billion=param_count, quant=quant
        )

    if model.size_bytes:
        estimated_mb = int((model.size_bytes * _GGUF_RUNTIME_OVERHEAD) / _MB) + 1
        return VRAMEstimate(
            estimated_mb=estimated_mb,
            method="file_size",
            parameter_count_billion=param_count,
            quant=quant,
        )

    if param_count is not None:
        bits = _QUANT_BITS_PER_WEIGHT.get(quant or "", _DEFAULT_QUANT_BITS)
        weight_bytes = param_count * 1e9 * (bits / 8.0)
        estimated_mb = int((weight_bytes * _GGUF_RUNTIME_OVERHEAD) / _MB) + 1
        return VRAMEstimate(
            estimated_mb=estimated_mb,
            method="formula",
            parameter_count_billion=param_count,
            quant=quant,
        )

    return VRAMEstimate(estimated_mb=0, method="unknown", parameter_count_billion=None, quant=quant)


def fits_in(model: DiscoveredModel, usable_vram_mb: int) -> bool:
    estimate = estimate_vram(model)
    if estimate.method == "unknown":
        return False
    return estimate.estimated_mb <= usable_vram_mb


def format_mb(mb: int) -> str:
    if mb >= 1024:
        return f"{mb / 1024:.1f} GB"
    return f"{mb} MB"


__all__ = [
    "VRAMEstimate",
    "estimate_vram",
    "fits_in",
    "format_mb",
    "parse_parameter_count_billion",
    "parse_quant",
]
