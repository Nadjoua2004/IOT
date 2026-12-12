"""Structured logging and database retry helpers (Phase 8)."""

from __future__ import annotations

import logging
import sys
import time
from typing import Callable, TypeVar

T = TypeVar("T")


def get_logger(name: str) -> logging.Logger:
    """Return a consistently formatted structured logger."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        formatter = logging.Formatter(
            fmt="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    return logger


def retry_connection(
    fn: Callable[[], T],
    service_name: str,
    retries: int = 5,
    delay_seconds: float = 2.0,
    logger: logging.Logger | None = None,
) -> T:
    """Retry a database connection call with exponential backoff."""
    log = logger or get_logger("retry")
    last_exc: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            if attempt == retries:
                log.error(
                    "Failed to connect to %s after %d attempts: %s",
                    service_name,
                    retries,
                    exc,
                )
                raise RuntimeError(
                    f"Could not connect to {service_name}. "
                    f"Ensure Docker Desktop is running and `docker compose up -d` is healthy. "
                    f"Original error: {exc}"
                ) from exc
            wait = delay_seconds * attempt
            log.warning(
                "%s connection attempt %d/%d failed (%s). Retrying in %.1fs...",
                service_name,
                attempt,
                retries,
                exc,
                wait,
            )
            time.sleep(wait)
    raise RuntimeError(f"Unexpected retry termination for {service_name}: {last_exc}")
