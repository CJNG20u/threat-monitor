from __future__ import annotations

import uvicorn

from .config import Settings


def main() -> None:
    settings = Settings.from_env()
    uvicorn.run(
        "app.main:app",
        host=settings.host,
        port=settings.port,
        log_config=None,
        access_log=True,
        proxy_headers=False,
        server_header=False,
        date_header=False,
        workers=1,
    )


if __name__ == "__main__":
    main()
