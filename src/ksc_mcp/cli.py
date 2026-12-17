from argparse import ArgumentParser

import uvicorn
from loguru import logger
from pydantic import ValidationError
from pydantic_settings import SettingsError

from .logging import configure_logging
from .server import create_app
from .settings import Settings


def main() -> None:
    parser = ArgumentParser(description="Run the Kaspersky Security Center MCP server.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    try:
        settings = Settings()
    except (ValidationError, SettingsError) as exc:
        configure_logging()
        fields = []
        if isinstance(exc, ValidationError):
            fields = [
                ".".join(str(part) for part in error["loc"]) or "settings"
                for error in exc.errors(include_input=False, include_context=False)
            ]
        logger.bind(event="invalid_settings", fields=fields).error("Invalid server configuration")
        raise SystemExit(1) from None

    configure_logging(settings.log_level)
    try:
        app = create_app(settings)
    except OSError as exc:
        logger.bind(event="startup_failed", error_type=type(exc).__name__).error(
            "Could not initialize the server"
        )
        raise SystemExit(1) from None
    uvicorn.run(app, host=args.host, port=args.port, log_config=None, access_log=False)
