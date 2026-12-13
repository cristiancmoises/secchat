"""Efficient real-time Server-Sent Events (SSE) broker with bounded buffers and presence."""

from __future__ import annotations

import asyncio
import json
from collections import defaultdict, deque
from typing import Any


class EventBroker:
    """Manages per-room SSE subscribers with Last-Event-ID replay and bounded memory."""

    def __init__(self, history_limit: int = 100, queue_maxsize: int = 64) -> None:
        self._subscribers: dict[str, set[asyncio.Queue[tuple[int, str, str]]]] = defaultdict(set)
        self._history: dict[str, deque[tuple[int, str, str]]] = defaultdict(
            lambda: deque(maxlen=history_limit)
        )
        self._queue_maxsize = queue_maxsize
        self._seq = 0

    def subscribe(
        self, room_id: str, last_event_id: int | None = None
    ) -> tuple[asyncio.Queue[tuple[int, str, str]], list[tuple[int, str, str]]]:
        q: asyncio.Queue[tuple[int, str, str]] = asyncio.Queue(maxsize=self._queue_maxsize)
        self._subscribers[room_id].add(q)
        replay: list[tuple[int, str, str]] = []
        if last_event_id is not None:
            for item in self._history.get(room_id, ()):
                if item[0] > last_event_id:
                    replay.append(item)
        return q, replay

    def unsubscribe(self, room_id: str, q: asyncio.Queue[tuple[int, str, str]]) -> None:
        subs = self._subscribers.get(room_id)
        if subs:
            subs.discard(q)
            if not subs:
                del self._subscribers[room_id]

    def active_count(self, room_id: str) -> int:
        return len(self._subscribers.get(room_id, ()))

    async def publish(self, room_id: str, event_type: str, payload: dict[str, Any]) -> int:
        self._seq += 1
        eid = self._seq
        encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        frame = (eid, event_type, encoded)
        self._history[room_id].append(frame)

        dead: list[asyncio.Queue[tuple[int, str, str]]] = []
        for q in list(self._subscribers.get(room_id, ())):
            try:
                q.put_nowait(frame)
            except asyncio.QueueFull:
                dead.append(q)
        for q in dead:
            self.unsubscribe(room_id, q)
        return eid

    async def publish_all_active(self, event_type: str, payload: dict[str, Any]) -> None:
        for room_id in list(self._subscribers.keys()):
            await self.publish(room_id, event_type, payload)

    def purge_user_history(self, user_id: str) -> None:
        """Remove cached SSE replay frames belonging to a deleted user."""
        for room_id, dq in list(self._history.items()):
            kept = deque(
                (item for item in dq if f'"author_uid":"{user_id}"' not in item[2]),
                maxlen=dq.maxlen,
            )
            self._history[room_id] = kept
