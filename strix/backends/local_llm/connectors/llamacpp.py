"""Connector for OpenAI-compatible ``/v1/chat/completions`` servers.

llama.cpp's built-in server, vLLM, and TabbyAPI all speak the same
OpenAI-compatible surface, so :class:`OpenAICompatibleConnector` here is the
one implementation all three use (see ``vllm.py``/``tabbyapi.py``, which are
thin ``engine_name`` subclasses). None of them hot-swap models — whatever
they were started with is what's loaded — so :meth:`load_model` is a no-op
health check, not a real load.

Native ``tools``/``tool_choice`` support varies by server version and the
model's own chat template. The request always includes ``tools`` when given
(most current llama.cpp/vLLM/TabbyAPI builds honor it), but the response is
also scanned for a JSON tool-call object embedded in plain text — the
documented fallback for older builds or chat templates that describe the
tool schema in the prompt instead of using grammar-constrained decoding.
"""

from __future__ import annotations

import json
import logging
import re
from typing import TYPE_CHECKING, Any

import httpx

from .base import BaseConnector, ChatResponse, ConnectorError, ToolCall


if TYPE_CHECKING:
    from collections.abc import AsyncIterator

logger = logging.getLogger(__name__)

# A fenced ```json ...``` block, or a bare {...} — either way we only trust
# it as a tool call if it parses as JSON and has the right shape (checked in
# _parse_tool_call_from_text below).
_JSON_BLOCK_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)
_BARE_JSON_RE = re.compile(r"\{.*\}", re.DOTALL)


class OpenAICompatibleConnector(BaseConnector):
    engine_name = "openai-compatible"

    async def is_healthy(self) -> bool:
        try:
            async with httpx.AsyncClient(timeout=5.0, headers=self.headers) as client:
                resp = await client.get(f"{self.base_url}/health")
                if resp.status_code == 404:
                    # Not every build ships /health (older llama.cpp
                    # servers); /v1/models is universal across all three.
                    resp = await client.get(f"{self.base_url}/v1/models")
        except httpx.HTTPError:
            return False
        return resp.status_code == 200

    async def load_model(self, *, progress_cb: Any = None) -> None:
        # Single-model server: whatever is running is already loaded. Still
        # verify it's actually reachable so a dead server fails here with a
        # clear message instead of on the first real chat call.
        if not await self.is_healthy():
            raise ConnectorError(
                self.engine_name,
                f"{self.base_url} is not responding — is the server still running?",
            )
        if progress_cb:
            progress_cb(
                f"{self.model} is already loaded "
                f"({self.engine_name} serves one model per process)."
            )

    async def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        max_tokens: int | None = None,
    ) -> ChatResponse:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "stream": False,
        }
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens
        if tools:
            payload["tools"] = tools

        resp = await self._request("POST", "/v1/chat/completions", json_body=payload)
        if resp.status_code != 200:
            raise ConnectorError(
                self.engine_name, f"chat request failed: HTTP {resp.status_code} {resp.text[:300]}"
            )

        data = resp.json()
        choices = data.get("choices") or [{}]
        message = choices[0].get("message") or {}
        content = message.get("content") or ""
        finish_reason = choices[0].get("finish_reason")

        tool_calls = _parse_native_tool_calls(message.get("tool_calls"))
        if not tool_calls and tools and content:
            parsed = _parse_tool_call_from_text(content, tools)
            if parsed is not None:
                tool_calls = [parsed]

        return ChatResponse(
            content=content,
            tool_calls=tool_calls,
            finish_reason="tool_calls" if tool_calls else finish_reason,
            raw=data,
        )

    async def stream_chat(
        self,
        messages: list[dict[str, Any]],
        *,
        temperature: float = 0.2,
        max_tokens: int | None = None,
    ) -> AsyncIterator[str]:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "stream": True,
        }
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout, headers=self.headers
            ) as client, client.stream(
                "POST", f"{self.base_url}/v1/chat/completions", json=payload
            ) as resp:
                if resp.status_code != 200:
                    body = await resp.aread()
                    raise ConnectorError(
                        self.engine_name,
                        f"stream request failed: HTTP {resp.status_code} {body[:300]!r}",
                    )
                async for line in resp.aiter_lines():
                    if not line.startswith("data:"):
                        continue
                    payload_str = line[len("data:") :].strip()
                    if payload_str == "[DONE]":
                        break
                    try:
                        chunk = json.loads(payload_str)
                    except json.JSONDecodeError:
                        continue
                    choices = chunk.get("choices") or [{}]
                    delta = (choices[0].get("delta") or {}).get("content") or ""
                    if delta:
                        yield delta
        except httpx.HTTPError as exc:
            raise ConnectorError(self.engine_name, f"stream request failed: {exc}") from exc


def _parse_native_tool_calls(raw_tool_calls: Any) -> list[ToolCall]:
    if not isinstance(raw_tool_calls, list):
        return []
    calls = []
    for i, tc in enumerate(raw_tool_calls):
        function = tc.get("function") or {}
        arguments = function.get("arguments")
        if isinstance(arguments, str):
            try:
                arguments = json.loads(arguments) if arguments.strip() else {}
            except json.JSONDecodeError:
                arguments = {}
        if not isinstance(arguments, dict):
            arguments = {}
        calls.append(
            ToolCall(
                id=tc.get("id") or f"call_{i}",
                name=function.get("name", ""),
                arguments=arguments,
            )
        )
    return calls


def _parse_tool_call_from_text(content: str, tools: list[dict[str, Any]]) -> ToolCall | None:
    """Best-effort fallback for engines/templates that describe the tool
    schema in the prompt and answer with embedded JSON instead of using
    grammar-constrained structured output. Only trusted when the parsed
    object names one of the tools that was actually offered — anything else
    is plain-text commentary, not a tool call."""
    known_names = {
        (t.get("function") or {}).get("name") for t in tools if t.get("type") == "function"
    }
    candidate = None
    block_match = _JSON_BLOCK_RE.search(content)
    if block_match:
        candidate = block_match.group(1)
    else:
        bare_match = _BARE_JSON_RE.search(content)
        if bare_match:
            candidate = bare_match.group(0)
    if not candidate:
        return None

    try:
        parsed = json.loads(candidate)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict):
        return None

    name = parsed.get("name") or parsed.get("tool") or parsed.get("function")
    if name not in known_names:
        return None
    arguments = parsed.get("arguments") or parsed.get("parameters") or {}
    if not isinstance(arguments, dict):
        return None
    return ToolCall(id="call_0", name=str(name), arguments=arguments)
