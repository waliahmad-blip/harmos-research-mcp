"""Production ASGI entry point."""

import uvicorn

from .config import Settings
from .observability import configure_logging
from .server import create_app


def main() -> None:
    settings = Settings.from_env()
    configure_logging(settings.log_level)
    uvicorn.run(
        create_app(settings),
        host=settings.host,
        port=settings.port,
        access_log=False,
        log_config=None,
        proxy_headers=False,
        server_header=False,
        limit_concurrency=64,
        backlog=256,
        timeout_keep_alive=15,
        timeout_graceful_shutdown=10,
        h11_max_incomplete_event_size=settings.max_body_bytes + 16_384,
    )


if __name__ == "__main__":
    main()
