"""Connector for Ollama's native API (``/api/chat``, ``/api/generate``,
``/api/pull``).

Ollama is the one engine here with real on-demand model loading *and*
remote model pulling, so it's also the only connector where
:meth:`OllamaConnector.load_model`/:meth:`OllamaConnector.pull_model` do
actual work — the OpenAI-compatible engines (llama.cpp/vLLM/TabbyAPI) only
ever serve the single model they were launched with, and have no equivalent
remote-pull API at all.
"""

from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING, Any

import httpx

from .base import BaseConnector, ChatResponse, ConnectorError, ToolCall


if TYPE_CHECKING:
    from collections.abc import AsyncIterator


logger = logging.getLogger(__name__)

# How long Ollama keeps the model resident in VRAM after the last request.
# Generous by default since a scan can run for a long time between calls
# that are individually fast (tool execution happens strix-side, not
# model-side, between chat turns).
_DEFAULT_KEEP_ALIVE = "30m"
_PULL_TIMEOUT_S = 600.0  # a multi-GB download over a home uplink needs real time


class OllamaConnector(BaseConnector):
    engine_name = "ollama"

    def __init__(
        self,
        base_url: str,
        model: str,
        *,
        timeout: float | None = None,
        auth: str | None = None,
        max_retries: int = 3,
        keep_alive: str = _DEFAULT_KEEP_ALIVE,
    ) -> None:
        super().__init__(base_url, model, timeout=timeout, auth=auth, max_retries=max_retries)
        self.keep_alive = keep_alive

    async def is_healthy(self) -> bool:
        try:
            async with httpx.AsyncClient(timeout=5.0, headers=self.headers) as client:
                resp = await client.get(self.base_url + "/")
        except httpx.HTTPError:
            return False
        return resp.status_code == 200

    async def load_model(self, *, progress_cb: Any = None) -> None:
        if progress_cb:
            progress_cb(f"Loading {self.model} into VRAM...")
        # The documented way to make Ollama load a model without generating
        # anything: POST /api/generate with no "prompt". The request blocks
        # until the model is resident (or errors), which is exactly the
        # synchronous "wait until ready" behavior a preload step needs.
        resp = await self._request(
            "POST", "/api/generate", json_body={"model": self.model, "keep_alive": self.keep_alive}
        )
        if resp.status_code == 404:
            raise ConnectorError(
                self.engine_name,
                f"'{self.model}' is not installed on {self.base_url}. Pull it first — "
                f"Strix can do this automatically, or run: ollama pull {self.model}",
            )
        if resp.status_code != 200:
            raise ConnectorError(
                self.engine_name,
                f"failed to load {self.model}: HTTP {resp.status_code} {resp.text[:300]}",
            )
        if progress_cb:
            progress_cb(f"{self.model} loaded.")

    async def pull_model(self, *, progress_cb: Any = None) -> None:
        """Download ``self.model`` via Ollama's own registry. Streams
        ``/api/pull``'s NDJSON progress events (``{"status": ..., "completed":
        ..., "total": ...}``) as percentage updates through ``progress_cb``;
        blocks until the pull finishes or errors, up to a 10-minute cap."""
        payload = {"model": self.model, "stream": True}
        url = f"{self.base_url}/api/pull"
        try:
            async with httpx.AsyncClient(
                timeout=_PULL_TIMEOUT_S, headers=self.headers
            ) as client, client.stream("POST", url, json=payload) as resp:
                if resp.status_code == 401:
                    raise ConnectorError(
                        self.engine_name, f"{self.base_url} rejected the request (401) — check auth"
                    )
                if resp.status_code != 200:
                    body = await resp.aread()
                    raise ConnectorError(
                        self.engine_name,
                        f"pull failed: HTTP {resp.status_code} {body[:300]!r}",
                    )
                last_status = ""
                async for line in resp.aiter_lines():
                    if not line.strip():
                        continue
                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if event.get("error"):
                        raise ConnectorError(self.engine_name, f"pull failed: {event['error']}")
                    status = event.get("status", "")
                    total = event.get("total")
                    completed = event.get("completed")
                    if progress_cb and status and (status != last_status or total):
                        last_status = status
                        if total and completed is not None:
                            pct = 100 * completed / total if total else 0
                            progress_cb(f"Pulling {self.model}... {status} ({pct:.0f}%)")
                        else:
                            progress_cb(f"Pulling {self.model}... {status}")
                    if status == "success":
                        break
        except httpx.HTTPError as exc:
            raise ConnectorError(self.engine_name, f"pull failed: {exc}") from exc
        if progress_cb:
            progress_cb(f"{self.model} pulled.")

    async def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        max_tokens: int | None = None,
    ) -> ChatResponse:
        options: dict[str, Any] = {"temperature": temperature}
        if max_tokens is not None:
            options["num_predict"] = max_tokens
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "options": options,
            "keep_alive": self.keep_alive,
        }
        if tools:
            payload["tools"] = tools

        resp = await self._request("POST", "/api/chat", json_body=payload)
        if resp.status_code != 200:
            raise ConnectorError(
                self.engine_name, f"chat request failed: HTTP {resp.status_code} {resp.text[:300]}"
            )

        data = resp.json()
        message = data.get("message") or {}
        tool_calls = [
            ToolCall(
                id=f"call_{i}",
                name=(tc.get("function") or {}).get("name", ""),
                arguments=_coerce_arguments((tc.get("function") or {}).get("arguments")),
            )
            for i, tc in enumerate(message.get("tool_calls") or [])
        ]
        return ChatResponse(
            content=message.get("content", "") or "",
            tool_calls=tool_calls,
            finish_reason="tool_calls" if tool_calls else ("stop" if data.get("done") else None),
            raw=data,
        )

    async def stream_chat(
        self,
        messages: list[dict[str, Any]],
        *,
        temperature: float = 0.2,
        max_tokens: int | None = None,
    ) -> AsyncIterator[str]:
        options: dict[str, Any] = {"temperature": temperature}
        if max_tokens is not None:
            options["num_predict"] = max_tokens
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": True,
            "options": options,
            "keep_alive": self.keep_alive,
        }
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout, headers=self.headers
            ) as client, client.stream("POST", f"{self.base_url}/api/chat", json=payload) as resp:
                if resp.status_code != 200:
                    body = await resp.aread()
                    raise ConnectorError(
                        self.engine_name,
                        f"stream request failed: HTTP {resp.status_code} {body[:300]!r}",
                    )
                async for line in resp.aiter_lines():
                    if not line.strip():
                        continue
                    try:
                        chunk = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    delta = (chunk.get("message") or {}).get("content", "")
                    if delta:
                        yield delta
                    if chunk.get("done"):
                        break
        except httpx.HTTPError as exc:
            raise ConnectorError(self.engine_name, f"stream request failed: {exc}") from exc


def _coerce_arguments(arguments: Any) -> dict[str, Any]:
    """Ollama returns tool-call arguments as a JSON object already, but be
    defensive against a stringified-JSON variant some model/template
    combinations still produce."""
    if isinstance(arguments, dict):
        return arguments
    if isinstance(arguments, str):
        try:
            parsed = json.loads(arguments)
        except json.JSONDecodeError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}
