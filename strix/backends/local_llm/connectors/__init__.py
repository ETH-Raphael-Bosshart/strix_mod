"""Per-engine connectors sharing :class:`~.base.BaseConnector`'s interface."""

from .base import BaseConnector, ChatResponse, ConnectorError, ToolCall
from .llamacpp import OpenAICompatibleConnector
from .ollama import OllamaConnector
from .tabbyapi import TabbyAPIConnector
from .vllm import VLLMConnector


_CONNECTOR_BY_SERVICE: dict[str, type[BaseConnector]] = {
    "ollama": OllamaConnector,
    "llamacpp": OpenAICompatibleConnector,
    "vllm": VLLMConnector,
    "tabbyapi": TabbyAPIConnector,
}


def connector_for(service_name: str, base_url: str, model: str, **kwargs: object) -> BaseConnector:
    """Build the right connector for a discovery-reported service name
    (``"ollama"``/``"llamacpp"``/``"vllm"``/``"tabbyapi"``)."""
    connector_cls = _CONNECTOR_BY_SERVICE.get(service_name)
    if connector_cls is None:
        raise ValueError(f"no connector for service {service_name!r}")
    return connector_cls(base_url, model, **kwargs)  # type: ignore[arg-type]


__all__ = [
    "BaseConnector",
    "ChatResponse",
    "ConnectorError",
    "OllamaConnector",
    "OpenAICompatibleConnector",
    "TabbyAPIConnector",
    "ToolCall",
    "VLLMConnector",
    "connector_for",
]
