"""Difusión de eventos en tiempo real hacia la interfaz por WebSocket."""
from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from fastapi import WebSocket


class ConnectionManager:
    def __init__(self) -> None:
        self._clients: set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            self._clients.add(ws)

    async def disconnect(self, ws: WebSocket) -> None:
        async with self._lock:
            self._clients.discard(ws)

    async def broadcast(self, event_type: str, payload: Any = None) -> None:
        message = {"type": event_type, "ts": time.time(), "payload": payload}
        async with self._lock:
            clients = list(self._clients)
        dead: list[WebSocket] = []
        for ws in clients:
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        if dead:
            async with self._lock:
                for ws in dead:
                    self._clients.discard(ws)

    @property
    def client_count(self) -> int:
        return len(self._clients)


class WebSocketLogHandler(logging.Handler):
    """Reenvía los registros del motor a la interfaz como eventos `log`."""

    def __init__(self, manager: ConnectionManager, loop: asyncio.AbstractEventLoop) -> None:
        super().__init__(level=logging.INFO)
        self._manager = manager
        self._loop = loop

    def emit(self, record: logging.LogRecord) -> None:
        if self._manager.client_count == 0:
            return
        payload = {
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": self.format(record),
        }
        try:
            asyncio.run_coroutine_threadsafe(self._manager.broadcast("log", payload), self._loop)
        except RuntimeError:
            pass  # el bucle ya se cerró
