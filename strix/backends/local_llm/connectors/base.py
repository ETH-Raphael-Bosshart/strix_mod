"""Common interface every inference-engine connector implements.

The LocalLLM backend talks to Ollama, llama.cpp, vLLM, and TabbyAPI through
this one shape so ``backend.py``'s scan loop never has to know which engine
is actually behind the wire. Messages and tool definitions follow the
OpenAI chat-completions schema (``{"role": ..., "content": ...}`` /
function-style tool specs) since every engine here either speaks it natively
(llama.cpp/vLLM/TabbyAPI) or maps cleanly onto it (Ollama).

Every connector doubles as the *remote worker* client — ``base_url`` is
happily ``http://100.x.x.x:11434`` (a Tailscale IP) as much as
``http://127.0.0.1:11434``. :func:`request_with_retry` is what makes that
safe to do routinely: a real network between here and the worker means an
occasional dropped packet or momentary hiccup is normal, not fatal, so
POST/GET calls get a few retries with exponential backoff before giving up.
"""

from __future__ import annotations

import asyncio
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

import httpx


if TYPE_CHECKING:
    from collections.abc import AsyncIterator

logger = logging.getLogger(__name__)

_LOCAL_HOSTNAMES = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
_LOCAL_TIMEOUT_S = 60.0
_REMOTE_TIMEOUT_S = 300.0
_BACKOFF_BASE_S = 1.0


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class ChatResponse:
    content: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    finish_reason: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def has_tool_calls(self) -> bool:
        return bool(self.tool_calls)


class ConnectorError(RuntimeError):
    """Wraps a connector-level failure (connection refused, non-2xx
    response, malformed body) with the engine name, so callers can print a
    useful "which server, which endpoint" message instead of a bare
    ``httpx`` traceback."""

    def __init__(self, engine: str, message: str) -> None:
        self.engine = engine
        super().__init__(f"[{engine}] {message}")


def is_local_url(base_url: str) -> bool:
    return (urlparse(base_url).hostname or "") in _LOCAL_HOSTNAMES


async def request_with_retry(
    method: str,
    url: str,
    *,
    engine: str,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    timeout: float,
    max_retries: int = 3,
) -> httpx.Response:
    """One HTTP call, retried up to ``max_retries`` times (exponential
    backoff: 1s, 2s, 4s, ...) on any transport-level failure (timeout,
    connection refused/reset, a response that never completed, ...) — what
    an unreliable network between here and a remote worker actually
    produces. A non-2xx *response* is returned as-is, not retried: that's
    the server answering, just with bad news, and retrying it won't change
    the answer."""
    last_exc: Exception | None = None
    for attempt in range(max_retries):
        try:
            async with httpx.AsyncClient(timeout=timeout, headers=headers) as client:
                return await client.request(method, url, json=json_body)
        except httpx.TransportError as exc:
            last_exc = exc
            if attempt + 1 >= max_retries:
                break
            delay = _BACKOFF_BASE_S * (2**attempt)
            logger.warning(
                "[%s] %s %s failed (attempt %d/%d): %s — retrying in %.0fs",
                engine, method, url, attempt + 1, max_retries, exc, delay,
            )
            await asyncio.sleep(delay)
    raise ConnectorError(engine, f"{method} {url} failed after {max_retries} attempts: {last_exc}")


class BaseConnector(ABC):
    """One connected inference engine instance, already pointed at a
    specific model. ``model`` is fixed at construction time — swapping
    models means constructing a new connector (and, for Ollama, calling
    :meth:`load_model` first so the swap doesn't happen lazily mid-scan)."""

    engine_name: str = "base"

    def __init__(
        self,
        base_url: str,
        model: str,
        *,
        timeout: float | None = None,
        auth: str | None = None,
        max_retries: int = 3,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.auth = auth
        self.max_retries = max_retries
        # Remote (non-localhost) endpoints get a longer default timeout — a
        # home PC across a Tailscale link is simply slower to reach than a
        # process on the same machine. An explicit `timeout` always wins.
        if timeout is not None:
            self.timeout = timeout
        else:
            self.timeout = _LOCAL_TIMEOUT_S if is_local_url(self.base_url) else _REMOTE_TIMEOUT_S

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.auth}"} if self.auth else {}

    async def _request(
        self, method: str, path: str, *, json_body: dict[str, Any] | None = None
    ) -> httpx.Response:
        return await request_with_retry(
            method,
            f"{self.base_url}{path}",
            engine=self.engine_name,
            headers=self.headers,
            json_body=json_body,
            timeout=self.timeout,
            max_retries=self.max_retries,
        )

    @abstractmethod
    async def is_healthy(self) -> bool:
        """True if the engine responds at all right now."""

    @abstractmethod
    async def load_model(self, *, progress_cb: Any = None) -> None:
        """Ensure ``self.model`` is loaded and ready to serve.

        A no-op for engines that only ever serve the single model they were
        started with (llama.cpp/vLLM/TabbyAPI, typically) — there is nothing
        to load, it's already resident. Ollama is the one engine here with
        real on-demand loading, so this is where that happens.
        ``progress_cb(message: str)``, if given, is called with human-facing
        status updates ("Loading qwen2.5:32b into VRAM...").
        """

    @abstractmethod
    async def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        max_tokens: int | None = None,
    ) -> ChatResponse:
        """One non-streaming chat turn. ``tools`` follows the OpenAI
        function-tool schema; engines without native tool-calling raise
        :class:`NotImplementedError` from here — the backend's ReAct-style
        fallback loop (see ``backend.py``) is what drives those instead."""

    @abstractmethod
    def stream_chat(
        self,
        messages: list[dict[str, Any]],
        *,
        temperature: float = 0.2,
        max_tokens: int | None = None,
    ) -> AsyncIterator[str]:
        """Yield plain-text content deltas as they arrive, for live console
        output. Tool-calling turns use :meth:`chat` instead — reconstructing
        tool-call deltas incrementally is engine-specific and not needed for
        anything this backend does with the result."""

    @property
    def supports_tools(self) -> bool:
        """Whether :meth:`chat` can be trusted to return ``tool_calls``.
        False routes the agent loop through the ReAct-style text-based
        fallback instead of native tool-calling."""
        return True

    async def pull_model(self, *, progress_cb: Any = None) -> None:
        """Download/prepare ``self.model`` if the engine doesn't already
        have it. Only Ollama has a remote-pull API (see
        ``OllamaConnector.pull_model``) — every other engine here serves
        whatever it was launched with and has no equivalent, so the default
        is a clear, actionable refusal rather than silently doing nothing."""
        del progress_cb  # part of the shared signature; unused by the default refusal
        raise ConnectorError(
            self.engine_name,
            f"{self.engine_name} has no built-in model pull/download API. Load "
            f"'{self.model}' manually — point its config/launch command at the .gguf "
            "file and restart it — then retry.",
        )
