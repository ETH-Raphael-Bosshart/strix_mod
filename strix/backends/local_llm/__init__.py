"""LocalLLM native backend for Strix.

Runs the pentesting agent entirely offline against a self-hosted model —
Ollama, llama.cpp, vLLM, or TabbyAPI — instead of a cloud LLM API or a coding
CLI's own subscription. No API key, no ANTHROPIC_API_KEY/OPENAI_API_KEY, no
network egress beyond the local inference service.

``strix --backend local-llm`` auto-discovers the host's GPU(s), any already
running inference service, and its installed models, then picks the largest
one that fits in the available VRAM (see
:mod:`strix.backends.local_llm.model_registry` for the recommendation table
that decision is based on). ``--model`` overrides the pick.
"""

from .backend import run_local_llm_scan


__all__ = ["run_local_llm_scan"]
