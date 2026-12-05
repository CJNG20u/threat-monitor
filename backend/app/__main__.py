from __future__ import annotations

import asyncio
import contextlib
import logging
import sys

import uvicorn

from .config import Settings
from .main import ListenerBoundary, create_app

logger = logging.getLogger(__name__)


class _QuietSignalServer(uvicorn.Server):
    """Secondary listener must not steal or restore process signal handlers."""

    @contextlib.contextmanager
    def capture_signals(self):
        yield


async def _serve(settings: Settings) -> None:
    app = create_app(settings)
    dashboard_config = uvicorn.Config(
        ListenerBoundary(app, "dashboard"),
        host=settings.host,
        port=settings.port,
        log_config=None,
        access_log=True,
        proxy_headers=False,
        server_header=False,
        date_header=False,
        lifespan="off",
    )
    agent_config = uvicorn.Config(
        ListenerBoundary(app, "agent"),
        host=settings.agent_host,
        port=settings.agent_port,
        log_config=None,
        access_log=True,
        proxy_headers=False,
        server_header=False,
        date_header=False,
        lifespan="off",
    )
    dashboard_server = uvicorn.Server(dashboard_config)
    agent_server = _QuietSignalServer(agent_config)
    logger.info(
        "starting listeners dashboard=%s:%s agent=%s:%s",
        settings.host,
        settings.port,
        settings.agent_host,
        settings.agent_port,
    )
    async with app.router.lifespan_context(app):
        dashboard_task = asyncio.create_task(
            dashboard_server.serve(), name="dashboard-listener"
        )
        agent_task = asyncio.create_task(agent_server.serve(), name="agent-listener")
        try:
            await asyncio.wait(
                {dashboard_task, agent_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
        finally:
            dashboard_server.should_exit = True
            agent_server.should_exit = True
            results = await asyncio.gather(
                dashboard_task, agent_task, return_exceptions=True
            )
            for result in results:
                if isinstance(result, Exception):
                    raise result


def main() -> None:
    settings = Settings.from_env()
    asyncio.run(_serve(settings))


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] in {"create-admin", "reset-password"}:
        from .admin_cli import main as admin_main

        raise SystemExit(admin_main(sys.argv[1:]))
    main()
