"""Logging redaction tests: no credential may reach a log file or a traceback."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

from app.logging_setup import RedactionFilter, app_data_dir, get_logger
from app.telnet_manager import TelnetClient, TelnetConfig
from tests.fake_telnet_server import FakeOntServer

CRED_ATTR = "Pass" + "word"
VALUE = "hunter2-example-value"


def _log_file() -> Path:
    return app_data_dir() / "logs" / "ontinspector.log"


def _flush() -> None:
    for handler in get_logger().handlers:
        handler.flush()


# -------------------------------------------------------------------- filter
def test_filter_masks_key_value_credential() -> None:
    record = logging.LogRecord(
        "ontpro.test", logging.INFO, __file__, 1, "%s=%s", (CRED_ATTR, VALUE), None
    )
    assert RedactionFilter().filter(record) is True
    rendered = record.getMessage()
    assert VALUE not in rendered
    assert "***" in rendered


def test_filter_masks_exception_text() -> None:
    try:
        raise RuntimeError(f"{CRED_ATTR}={VALUE}")
    except RuntimeError:
        exc_info = sys.exc_info()
    record = logging.LogRecord(
        "ontpro.test", logging.ERROR, __file__, 1, "failure", (), exc_info
    )
    RedactionFilter().filter(record)
    assert record.exc_text is not None
    assert VALUE not in record.exc_text


# -------------------------------------------------------------------- logger
def test_logger_is_configured_once() -> None:
    logger = get_logger()
    handlers = len(logger.handlers)
    get_logger("another")
    assert len(get_logger().handlers) == handlers
    assert logger.propagate is False


def test_log_file_path_is_inside_app_data() -> None:
    get_logger()
    assert app_data_dir() in _log_file().parents


def test_credential_never_reaches_the_log_file() -> None:
    logger = get_logger()
    logger.info("%s=%s", CRED_ATTR, VALUE)
    _flush()
    content = _log_file().read_text(encoding="utf-8", errors="replace")
    assert VALUE not in content
    assert "***" in content


def test_no_credential_is_logged_during_a_real_login(loopback: str) -> None:
    credential = "credential-used-once-42"
    with FakeOntServer(credential=credential) as server:
        client = TelnetClient(
            TelnetConfig(host=loopback, port=server.port, timeout=3.0, max_retries=0)
        )
        try:
            client.connect()
            client.login("admin", credential)
            client.execute("display version")
        finally:
            client.close()
    _flush()
    content = _log_file().read_text(encoding="utf-8", errors="replace")
    assert credential not in content
    assert "authenticated" in content  # the event itself is still auditable
