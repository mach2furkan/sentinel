import asyncio
from typing import Any

from fastapi import WebSocket
from fastapi.encoders import jsonable_encoder


class Hub:
    """Fans server side changes out to the connected dashboard sessions."""

    def __init__(self) -> None:
        # Every connection with the account it was opened by.
        self.clients: dict[WebSocket, str] = {}

    async def connect(self, websocket: WebSocket, username: str, protocol: str | None = None) -> None:
        await websocket.accept(subprotocol=protocol)
        self.clients[websocket] = username

    def disconnect(self, websocket: WebSocket) -> None:
        self.clients.pop(websocket, None)

    async def end_sessions(self, username: str) -> None:
        """Close the connections of an account whose sessions were ended. A session that is still valid reconnects."""
        ended = [client for client, owner in self.clients.items() if owner == username]
        for client in ended:
            self.disconnect(client)
        await asyncio.gather(
            *(asyncio.wait_for(client.close(code=4401), timeout=2) for client in ended), return_exceptions=True
        )

    async def broadcast(self, message: dict[str, Any]) -> None:
        if not self.clients:
            return
        clients = list(self.clients)
        message = jsonable_encoder(message)
        results = await asyncio.gather(
            *(asyncio.wait_for(client.send_json(message), timeout=2) for client in clients),
            return_exceptions=True,
        )
        for client, result in zip(clients, results, strict=True):
            if isinstance(result, Exception):
                self.disconnect(client)


hub = Hub()
