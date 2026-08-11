"""TabbyAPI (ExLlamaV2) connector — also OpenAI-compatible."""

from __future__ import annotations

from .llamacpp import OpenAICompatibleConnector


class TabbyAPIConnector(OpenAICompatibleConnector):
    engine_name = "tabbyapi"
