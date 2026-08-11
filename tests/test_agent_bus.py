"""Tests for strix.agents.agent_bus (Group 3 multi-agent orchestration)."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from strix.agents.agent_bus import (
    FindingMessage,
    InProcessAgentBus,
    QuestionMessage,
    RedisAgentBus,
    StatusMessage,
    create_agent_bus,
)


def _finding(agent: str = "web", tags: list[str] | None = None) -> FindingMessage:
    return FindingMessage(
        agent=agent,
        title="Reflected XSS",
        category="xss",
        severity="high",
        target="https://example.com",
        detail="found in ?q=",
        correlation_tags=tags or [],
    )


async def test_publish_delivers_to_subscriber() -> None:
    bus = InProcessAgentBus()
    queue = await bus.subscribe("findings")
    await bus.publish(_finding())

    received = await asyncio.wait_for(queue.get(), timeout=1)
    assert received.title == "Reflected XSS"


async def test_publish_routes_by_message_type() -> None:
    bus = InProcessAgentBus()
    findings_q = await bus.subscribe("findings")
    status_q = await bus.subscribe("status")
    questions_q = await bus.subscribe("questions")

    await bus.publish(_finding())
    await bus.publish(StatusMessage(agent="recon", status="running"))
    await bus.publish(QuestionMessage(agent="web", question="is this in scope?"))

    assert findings_q.qsize() == 1
    assert status_q.qsize() == 1
    assert questions_q.qsize() == 1


async def test_multiple_subscribers_all_receive() -> None:
    bus = InProcessAgentBus()
    q1 = await bus.subscribe("findings")
    q2 = await bus.subscribe("findings")

    await bus.publish(_finding())

    assert q1.qsize() == 1
    assert q2.qsize() == 1


async def test_unsubscribe_stops_delivery() -> None:
    bus = InProcessAgentBus()
    queue = await bus.subscribe("findings")
    await bus.unsubscribe("findings", queue)

    await bus.publish(_finding())
    assert queue.qsize() == 0


async def test_history_accumulates_across_publishes() -> None:
    bus = InProcessAgentBus()
    await bus.publish(_finding(agent="web"))
    await bus.publish(_finding(agent="recon"))

    history = await bus.history("findings")
    assert len(history) == 2
    assert [f.agent for f in history] == ["web", "recon"]


async def test_history_late_subscriber_sees_nothing_new_but_history_available() -> None:
    bus = InProcessAgentBus()
    await bus.publish(_finding())

    queue = await bus.subscribe("findings")
    assert queue.qsize() == 0  # subscribing doesn't replay
    assert len(await bus.history("findings")) == 1  # but history has it


async def test_subscribe_unknown_channel_raises() -> None:
    bus = InProcessAgentBus()
    with pytest.raises(ValueError, match="unknown channel"):
        await bus.subscribe("bogus")  # type: ignore[arg-type]


def test_create_agent_bus_defaults_to_in_process() -> None:
    bus = create_agent_bus()
    assert isinstance(bus, InProcessAgentBus)


def test_create_agent_bus_with_client_uses_redis() -> None:
    bus = create_agent_bus(redis_client=object())
    assert isinstance(bus, RedisAgentBus)


class _FakeRedisClient:
    """Minimal in-memory stand-in for redis.asyncio.Redis, enough for RedisAgentBus."""

    def __init__(self) -> None:
        self._lists: dict[str, list[str]] = {}
        self._subscribers: dict[str, list[asyncio.Queue[dict[str, Any]]]] = {}

    async def rpush(self, key: str, value: str) -> None:
        self._lists.setdefault(key, []).append(value)

    async def lrange(self, key: str, start: int, end: int) -> list[str]:
        items = self._lists.get(key, [])
        if end == -1:
            return items[start:]
        return items[start : end + 1]

    async def publish(self, channel: str, payload: str) -> None:
        for queue in self._subscribers.get(channel, []):
            await queue.put({"type": "message", "data": payload})

    def pubsub(self) -> _FakePubSub:
        return _FakePubSub(self)


class _FakePubSub:
    def __init__(self, client: _FakeRedisClient) -> None:
        self._client = client
        self._channel: str | None = None
        self._queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

    async def subscribe(self, channel: str) -> None:
        self._channel = channel
        self._client._subscribers.setdefault(channel, []).append(self._queue)

    async def unsubscribe(self, channel: str) -> None:
        subs = self._client._subscribers.get(channel, [])
        if self._queue in subs:
            subs.remove(self._queue)

    async def listen(self) -> Any:
        while True:
            yield await self._queue.get()


async def test_redis_bus_publish_and_history_round_trip() -> None:
    client = _FakeRedisClient()
    bus = RedisAgentBus(client)

    await bus.publish(_finding(agent="cloud"))
    history = await bus.history("findings")

    assert len(history) == 1
    assert history[0].agent == "cloud"
    assert isinstance(history[0], FindingMessage)


async def test_redis_bus_subscribe_delivers_live_messages() -> None:
    client = _FakeRedisClient()
    bus = RedisAgentBus(client)

    queue = await bus.subscribe("findings")
    await bus.publish(_finding(agent="ai_redteam"))

    received = await asyncio.wait_for(queue.get(), timeout=1)
    assert received.agent == "ai_redteam"

    await bus.unsubscribe("findings", queue)


async def test_redis_bus_unsubscribe_is_idempotent_for_unknown_queue() -> None:
    client = _FakeRedisClient()
    bus = RedisAgentBus(client)
    stray_queue: asyncio.Queue[Any] = asyncio.Queue()
    await bus.unsubscribe("findings", stray_queue)  # should not raise
