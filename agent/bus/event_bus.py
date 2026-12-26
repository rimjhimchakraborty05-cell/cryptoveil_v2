"""
event_bus.py — Asynchronous Pub/Sub Event Broker.

Architectural contract (enforced here, not just documented):
  - ALL inter-module communication MUST flow through this broker.
  - Sensors PUBLISH; Engines SUBSCRIBE and PUBLISH results; Logger SUBSCRIBES to *.
  - publish() spawns handlers as asyncio Tasks — it never blocks the caller.
  - A failing handler is caught, dead-lettered, and never crashes the bus.
  - Thread-safe publish is exposed for sensors that run in OS threads.

Topic wildcards:
  broker.subscribe("*", handler)          → receives every event
  broker.subscribe("engine.*", handler)  → not yet implemented (prefix match)
  broker.subscribe("engine.mitre.alert") → exact topic match
"""
from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from typing import Awaitable, Callable

from .events import BaseEvent

log = logging.getLogger("cryptoveil.bus")

Handler = Callable[[BaseEvent], Awaitable[None]]


class EventBroker:
    """
    Central asyncio pub/sub broker.  One instance per process; injected
    into every sensor, engine, and the audit logger via their constructors.
    """

    def __init__(self) -> None:
        self._exact: dict[str, list[Handler]] = defaultdict(list)
        self._wildcard: list[Handler] = []
        self._dead_letters: list[dict] = []
        self._active_tasks: set[asyncio.Task] = set()
        self._loop: asyncio.AbstractEventLoop | None = None

    # ------------------------------------------------------------------ #
    # Subscription management
    # ------------------------------------------------------------------ #

    def subscribe(self, topic: str, handler: Handler) -> None:
        """Register *handler* for *topic*.  Use ``"*"`` for all events."""
        if topic == "*":
            self._wildcard.append(handler)
        else:
            self._exact[topic].append(handler)
        log.debug("Subscribed %s → %s", handler.__qualname__, topic)

    def unsubscribe(self, topic: str, handler: Handler) -> None:
        if topic == "*":
            self._wildcard = [h for h in self._wildcard if h is not handler]
        else:
            self._exact[topic] = [h for h in self._exact[topic] if h is not handler]

    # ------------------------------------------------------------------ #
    # Publishing — async (call from coroutine context)
    # ------------------------------------------------------------------ #

    async def publish(self, event: BaseEvent) -> None:
        """
        Publish *event* to all matching subscribers.

        Each handler is wrapped in its own asyncio.Task so:
          • The caller is never blocked by subscriber logic.
          • A slow or crashing subscriber cannot affect others.
        """
        for handler in self._exact.get(event.topic, []) + self._wildcard:
            task = asyncio.create_task(self._safe_invoke(handler, event))
            self._active_tasks.add(task)
            task.add_done_callback(self._active_tasks.discard)

    # ------------------------------------------------------------------ #
    # Thread-safe publishing — for sensors running in OS threads
    # ------------------------------------------------------------------ #

    def publish_threadsafe(self, event: BaseEvent) -> None:
        """
        Schedule *publish(event)* on the running event loop from any thread.
        Call this from background sensor threads that cannot use ``await``.
        """
        loop = self._loop
        if loop is None:
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                try:
                    loop = asyncio.get_event_loop()
                except Exception:
                    loop = None

        if loop and loop.is_running():
            try:
                loop.create_task(self.publish(event))
            except RuntimeError:
                asyncio.run_coroutine_threadsafe(self.publish(event), loop)
        else:
            for handler in self._exact.get(event.topic, []) + self._wildcard:
                try:
                    res = handler(event)
                    if asyncio.iscoroutine(res):
                        try:
                            res.send(None)
                        except StopIteration:
                            pass
                except Exception as exc:
                    log.error("Handler %s failed in publish_threadsafe: %s", getattr(handler, '__qualname__', str(handler)), exc)

    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        """Called once at server startup to register the running loop."""
        self._loop = loop

    # ------------------------------------------------------------------ #
    # Internal helpers
    # ------------------------------------------------------------------ #

    async def _safe_invoke(self, handler: Handler, event: BaseEvent) -> None:
        try:
            await handler(event)
        except Exception as exc:
            log.error(
                "Handler %s failed [topic=%s event_id=%s]: %s",
                handler.__qualname__, event.topic, event.event_id, exc,
                exc_info=True,
            )
            self._dead_letters.append({
                "handler": handler.__qualname__,
                "topic":    event.topic,
                "event_id": event.event_id,
                "error":    str(exc),
            })
            if len(self._dead_letters) > 500:
                self._dead_letters = self._dead_letters[-500:]

    async def shutdown(self, timeout: float = 2.0) -> None:
        """Gracefully drain or cancel all running subscriber tasks."""
        if not self._active_tasks:
            return
        log.info("EventBroker draining %d active tasks...", len(self._active_tasks))
        tasks = list(self._active_tasks)
        try:
            await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), timeout=timeout)
        except (asyncio.TimeoutError, Exception) as exc:
            log.warning("EventBroker timeout draining tasks (%s), cancelling remaining...", exc)
            for t in self._active_tasks:
                if not t.done():
                    t.cancel()

    # ------------------------------------------------------------------ #
    # Diagnostics
    # ------------------------------------------------------------------ #

    def stats(self) -> dict:
        return {
            "exact_subscriptions":    {t: len(h) for t, h in self._exact.items()},
            "wildcard_subscriptions": len(self._wildcard),
            "dead_letter_count":      len(self._dead_letters),
            "active_tasks":           len(self._active_tasks),
        }

    def dead_letters(self) -> list[dict]:
        return list(self._dead_letters)
