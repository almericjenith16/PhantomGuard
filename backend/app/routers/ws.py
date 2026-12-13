"""Real-time WebSocket endpoint with Origin validation and first-message JWT auth."""

from __future__ import annotations

import asyncio
import json
from typing import Set

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.security import decode_access_token, validate_ws_origin


router = APIRouter(tags=["WebSocket"])


class ConnectionManager:
    def __init__(self) -> None:
        self.active: Set[WebSocket] = set()

    async def connect(self, ws: WebSocket) -> None:
        self.active.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self.active.discard(ws)

    async def broadcast(self, message: dict) -> None:
        if not self.active:
            return
        payload = json.dumps(message)
        dead = []
        for ws in list(self.active):
            try:
                await ws.send_text(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.active.discard(ws)


ws_manager = ConnectionManager()


@router.websocket("/ws/soc")
async def soc_websocket(websocket: WebSocket):
    origin = websocket.headers.get("origin")
    # Strict Origin allowlist check to prevent Cross-Site WebSocket Hijacking (CSWSH)
    if not validate_ws_origin(origin):
        await websocket.close(code=1008)
        return

    await websocket.accept()

    # First-message authentication (avoids putting tokens in URL query strings)
    try:
        raw_auth = await asyncio.wait_for(websocket.receive_text(), timeout=8.0)
        auth_msg = json.loads(raw_auth)
        token = auth_msg.get("token", "") if isinstance(auth_msg, dict) else ""
        claims = decode_access_token(token)
        if not claims:
            await websocket.send_text(json.dumps({"type": "error", "detail": "Unauthorized"}))
            await websocket.close(code=1008)
            return
    except Exception:
        await websocket.close(code=1008)
        return

    await ws_manager.connect(websocket)
    await websocket.send_text(
        json.dumps({"type": "connected", "data": {"user": claims["sub"], "role": claims["role"]}})
    )

    try:
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_text(json.dumps({"type": "pong"}))
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)
