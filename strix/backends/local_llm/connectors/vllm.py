"""vLLM connector — vLLM's OpenAI-compatible server is byte-for-byte the
same surface :class:`OpenAICompatibleConnector` already implements."""

from __future__ import annotations

from .llamacpp import OpenAICompatibleConnector


class VLLMConnector(OpenAICompatibleConnector):
    engine_name = "vllm"
