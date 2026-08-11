"""Async pub/sub message bus for multi-agent coordination.

In-process (``asyncio.Queue``) by default — one ``AgentBus`` per scan, same
scoping as ``ReportCollector``/``ReActEngine``. ``RedisAgentBus`` implements
the identical interface backed by Redis pub/sub + a list for history, for
scaling coordination across multiple processes/hosts; which one a caller
gets is just ``create_agent_bus(redis_client=...)``, everything else
(message types, publish/subscribe/history) is identical either way.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from typing import Any, Literal


logger = logging.getLogger(__name__)

Channel = Literal["findings", "status", "questions"]
_CHANNELS: tuple[Channel, ...] = ("findings", "status", "questions")


@dataclass
class FindingMessage:
    agent: str
    title: str
    category: str
    severity: str
    target: str
    detail: str
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: float = field(default_factory=time.time)
    # Shared tags (e.g. "jwt", "aws") let the coordinator correlate findings
    # from different specialists into a candidate kill chain.
    correlation_tags: list[str] = field(default_factory=list)
    kind: Literal["finding"] = "finding"


@dataclass
class StatusMessage:
    agent: str
    status: str  # "starting" | "running" | "completed" | "failed" | "stalled"
    detail: str = ""
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: float = field(default_factory=time.time)
    kind: Literal["status"] = "status"


@dataclass
class QuestionMessage:
    agent: str
    question: str
    context: dict[str, Any] = field(default_factory=dict)
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: float = field(default_factory=time.time)
    kind: Literal["question"] = "question"


BusMessage = FindingMessage | StatusMessage | QuestionMessage

_MESSAGE_TYPES: dict[str, type[BusMessage]] = {
    "finding": FindingMessage,
    "status": StatusMessage,
    "question": QuestionMessage,
}


def _channel_for(message: BusMessage) -> Channel:
    if isinstance(message, FindingMessage):
        return "findings"
    if isinstance(message, StatusMessage):
        return "status"
    return "questions"


def _serialize(message: BusMessage) -> str:
    return json.dumps(asdict(message))


def _deserialize(raw: str) -> BusMessage:
    data = json.loads(raw)
    cls = _MESSAGE_TYPES[data["kind"]]
    return cls(**data)


class AgentBus(ABC):
    """Common interface for the in-process and Redis-backed bus implementations."""

    @abstractmethod
    async def publish(self, message: BusMessage) -> None: ...

    @abstractmethod
    async def subscribe(self, channel: Channel) -> asyncio.Queue[BusMessage]:
        """Return a queue that receives every message published from now on."""

    @abstractmethod
    async def unsubscribe(self, channel: Channel, queue: asyncio.Queue[BusMessage]) -> None: ...

    @abstractmethod
    async def history(self, channel: Channel) -> list[BusMessage]:
        """Every message published on ``channel`` so far (for late subscribers)."""


class InProcessAgentBus(AgentBus):
    """asyncio.Queue-backed bus. No external services, one instance per scan."""

    def __init__(self) -> None:
        self._subscribers: dict[Channel, list[asyncio.Queue[BusMessage]]] = {
            c: [] for c in _CHANNELS
        }
        self._history: dict[Channel, list[BusMessage]] = {c: [] for c in _CHANNELS}

    async def publish(self, message: BusMessage) -> None:
        channel = _channel_for(message)
        self._history[channel].append(message)
        for queue in self._subscribers[channel]:
            await queue.put(message)

    async def subscribe(self, channel: Channel) -> asyncio.Queue[BusMessage]:
        if channel not in _CHANNELS:
            raise ValueError(f"unknown channel {channel!r}")
        queue: asyncio.Queue[BusMessage] = asyncio.Queue()
        self._subscribers[channel].append(queue)
        return queue

    async def unsubscribe(self, channel: Channel, queue: asyncio.Queue[BusMessage]) -> None:
        subscribers = self._subscribers.get(channel, [])
        if queue in subscribers:
            subscribers.remove(queue)

    async def history(self, channel: Channel) -> list[BusMessage]:
        return list(self._history.get(channel, []))


class RedisAgentBus(AgentBus):
    """Redis pub/sub + list-backed bus, for coordination across processes/hosts.

    Takes an already-connected ``redis.asyncio.Redis``-shaped client (needs
    ``rpush``, ``lrange``, ``publish``, and ``pubsub()``) rather than a URL,
    so tests can inject a lightweight fake instead of requiring a live
    Redis server.
    """

    def __init__(self, client: Any, key_prefix: str = "strix:agent_bus") -> None:
        self._client = client
        self._prefix = key_prefix
        self._forward_tasks: dict[int, tuple[Any, asyncio.Task[None]]] = {}

    def _history_key(self, channel: Channel) -> str:
        return f"{self._prefix}:history:{channel}"

    def _pubsub_key(self, channel: Channel) -> str:
        return f"{self._prefix}:live:{channel}"

    async def publish(self, message: BusMessage) -> None:
        channel = _channel_for(message)
        payload = _serialize(message)
        await self._client.rpush(self._history_key(channel), payload)
        await self._client.publish(self._pubsub_key(channel), payload)

    async def subscribe(self, channel: Channel) -> asyncio.Queue[BusMessage]:
        if channel not in _CHANNELS:
            raise ValueError(f"unknown channel {channel!r}")
        queue: asyncio.Queue[BusMessage] = asyncio.Queue()
        pubsub = self._client.pubsub()
        await pubsub.subscribe(self._pubsub_key(channel))

        async def _forward() -> None:
            async for raw in pubsub.listen():
                if raw.get("type") != "message":
                    continue
                await queue.put(_deserialize(raw["data"]))

        task = asyncio.ensure_future(_forward())
        self._forward_tasks[id(queue)] = (pubsub, task)
        return queue

    async def unsubscribe(self, channel: Channel, queue: asyncio.Queue[BusMessage]) -> None:
        entry = self._forward_tasks.pop(id(queue), None)
        if entry is None:
            return
        pubsub, task = entry
        task.cancel()
        await pubsub.unsubscribe(self._pubsub_key(channel))

    async def history(self, channel: Channel) -> list[BusMessage]:
        raw_items = await self._client.lrange(self._history_key(channel), 0, -1)
        return [_deserialize(item) for item in raw_items]


def create_agent_bus(redis_client: Any = None) -> AgentBus:
    """Factory: an ``InProcessAgentBus`` unless a Redis client is supplied."""
    if redis_client is not None:
        return RedisAgentBus(redis_client)
    return InProcessAgentBus()
