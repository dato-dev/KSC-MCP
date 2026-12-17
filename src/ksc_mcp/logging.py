import logging
import sys
from time import perf_counter

from loguru import logger


class FrameworkLogHandler(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        log = logger.bind(source=record.name, source_line=record.lineno)
        if record.name == "uvicorn.error" and record.levelno <= logging.INFO:
            log.log(record.levelname, record.getMessage())
        elif record.levelno >= logging.WARNING:
            # Framework messages and tracebacks can include request data or environment values.
            error_type = (
                record.exc_info[0].__name__ if record.exc_info and record.exc_info[0] else None
            )
            log.bind(error_type=error_type).log(record.levelname, "Framework reported a problem")


def configure_logging(level: str = "INFO") -> None:
    logger.remove()
    logger.add(
        sys.stderr, level=level, format="{message}", serialize=True, backtrace=False, diagnose=False
    )
    logging.basicConfig(handlers=[FrameworkLogHandler()], level=logging.INFO, force=True)
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uvicorn_logger = logging.getLogger(name)
        uvicorn_logger.handlers.clear()
        uvicorn_logger.propagate = True


def elapsed_ms(started: float) -> float:
    return round((perf_counter() - started) * 1000, 2)
