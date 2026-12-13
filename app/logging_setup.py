"""Logging configuration with mandatory redaction.

Every log record produced by the application passes through RedactionFilter,
so a credential that accidentally reaches a log call is still masked. Records
are written to a rotating file inside the per-user application data directory
and, optionally, mirrored to stderr for console runs.
"""

from __future__ import annotations

import logging
import logging.handlers
import os
import sys
from pathlib import Path

from .security import redact

LOG_FORMAT = "%(asctime)s %(levelname)-8s %(name)-24s %(message)s"
_LOGGER_NAME = "ontpro"


def app_data_dir() -> Path:
    """Return the per-user application data directory (created on demand)."""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA") or str(Path.home())
    elif sys.platform == "darwin":
        base = str(Path.home() / "Library" / "Application Support")
    else:
        base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    target = Path(base) / "HuaweiONTInspectorPro"
    target.mkdir(parents=True, exist_ok=True)
    return target


class RedactionFilter(logging.Filter):
    """Mask secret-looking fragments in the final message and traceback text."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # pragma: no cover - defensive
            return True
        record.msg = redact(message)
        record.args = ()
        if record.exc_info and not record.exc_text:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
        if record.exc_text:
            record.exc_text = redact(record.exc_text)
        return True


def get_logger(name: str = _LOGGER_NAME) -> logging.Logger:
    """Return the shared application logger, configured exactly once."""
    logger = logging.getLogger(_LOGGER_NAME)
    if logger.handlers:
        return logger if name == _LOGGER_NAME else logging.getLogger(f"{_LOGGER_NAME}.{name}")

    logger.setLevel(logging.INFO)
    logger.propagate = False

    log_dir = app_data_dir() / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    file_handler = logging.handlers.RotatingFileHandler(
        log_dir / "ontinspector.log",
        maxBytes=2 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
    )
    file_handler.setFormatter(logging.Formatter(LOG_FORMAT))
    file_handler.addFilter(RedactionFilter())
    logger.addHandler(file_handler)

    if not getattr(sys, "frozen", False):
        stream = logging.StreamHandler()
        stream.setFormatter(logging.Formatter(LOG_FORMAT))
        stream.addFilter(RedactionFilter())
        logger.addHandler(stream)

    return logger if name == _LOGGER_NAME else logging.getLogger(f"{_LOGGER_NAME}.{name}")


__all__ = ["get_logger", "app_data_dir", "RedactionFilter", "LOG_FORMAT"]
