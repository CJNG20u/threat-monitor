"""Authenticated WebSocket event stream."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect

from ..auth import require_dashboard, validate_ws_origin

router = APIRouter()


@router.websocket("/ws/events")
async def events_socket(websocket: WebSocket, server_id: str = "all"):
    settings = websocket.app.state.settings
    if not validate_ws_origin(websocket, settings):
        await websocket.close(code=1008, reason="Origin not allowed")
        return
    try:
        # Authenticate using the same trusted-proxy/token rules as REST. Agent
        # credentials are not accepted by this dependency.
        await require_dashboard(websocket)
    except HTTPException:
        await websocket.close(code=1008, reason="Authentication required")
        return
    hub = websocket.app.state.hub
    if len(hub.clients) >= settings.ws_max_clients:
        await websocket.close(code=1013, reason="Too many live connections")
        return
    client = await hub.register(websocket, server_id or "all")
    try:
        while True:
            message = await websocket.receive_text()
            # Clients only send keepalive pings. Any large payload is ignored
            # rather than buffered or reflected.
            if len(message) > 64:
                await websocket.close(code=1009, reason="Payload too large")
                return
    except WebSocketDisconnect:
        pass
    finally:
        await hub.unregister(client)
