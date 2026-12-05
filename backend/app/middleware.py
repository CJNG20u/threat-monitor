"""ASGI middleware for streaming request-body size enforcement."""

from __future__ import annotations

from typing import Any

from starlette.responses import JSONResponse


class RequestBodyTooLarge(Exception):
    pass


class RequestSizeLimitMiddleware:
    """Enforce a hard body limit even when Content-Length is absent or lying.

    Starlette/FastAPI only exposes the pre-read headers, so a streaming wrapper
    is required to bound chunked ingestion and authentication requests.
    """

    def __init__(self, app: Any, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max(1, int(max_bytes))

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        total = 0
        response_started = False

        async def limited_receive():
            nonlocal total
            message = await receive()
            if message.get("type") == "http.request":
                total += len(message.get("body") or b"")
                if total > self.max_bytes:
                    raise RequestBodyTooLarge()
            return message

        async def tracked_send(message):
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracked_send)
        except RequestBodyTooLarge:
            if response_started:
                # The response already started; the client must reconnect. Do
                # not attempt to rewrite an in-flight response.
                return
            response = JSONResponse(
                {"detail": "Request body too large"}, status_code=413
            )
            await response(scope, receive, send)
