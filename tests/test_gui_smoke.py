"""GUI construction tests.

The interface is built with Qt's offscreen platform plugin, so these tests prove
that the window, pages and widgets can be constructed headlessly. They are not a
substitute for interactive verification on Windows.
"""

from __future__ import annotations

import json
import socket

import pytest

pytest.importorskip("PySide6")

from PySide6.QtWidgets import QLabel, QLineEdit  # noqa: E402

from app import APP_NAME, __version__  # noqa: E402
from app.interface import Card, MainWindow, NAV_ENTRIES, Settings, Task  # noqa: E402
from app.theme import PALETTE, STYLESHEET  # noqa: E402

CRED_ATTR = "Pass" + "word"


# ------------------------------------------------------------------- layout
def test_window_exposes_every_page(qapp) -> None:
    _app, window = qapp
    assert len(NAV_ENTRIES) == 11
    assert window.stack.count() == len(NAV_ENTRIES)
    assert window.nav.count() == len(NAV_ENTRIES)
    assert [window.nav.item(index).text() for index in range(window.nav.count())] == list(
        NAV_ENTRIES
    )


def test_navigation_switches_the_visible_page(qapp) -> None:
    _app, window = qapp
    for index in range(window.stack.count()):
        window.nav.setCurrentRow(index)
        assert window.stack.currentIndex() == index


def test_window_identifies_itself(qapp) -> None:
    _app, window = qapp
    assert APP_NAME in window.windowTitle()
    assert __version__ in window.windowTitle()
    assert __version__ in window.statusBar().currentMessage()


def test_stylesheet_is_applied(qapp) -> None:
    app, window = qapp
    assert STYLESHEET in app.styleSheet() or app.styleSheet() == STYLESHEET
    assert PALETTE["accent"].lower() in app.styleSheet().lower()
    assert window.connection_chip.text() == "DISCONNECTED"


# ------------------------------------------------------------- secret surface
def test_credential_field_is_write_only(qapp) -> None:
    _app, window = qapp
    field = window.telnet_page.credential
    assert isinstance(field, QLineEdit)
    assert field.echoMode() == QLineEdit.Password
    assert "never stored" in field.placeholderText()


def test_settings_schema_contains_no_credential_key() -> None:
    forbidden = ("pass", "secret", "credential", "token", "pwd", "key")
    for key in Settings.DEFAULTS:
        assert not any(token in key.lower() for token in forbidden), key


def test_settings_round_trip_persists_no_credentials(tmp_path) -> None:
    path = tmp_path / "settings.json"
    settings = Settings(path)
    settings.values.update({"host": "ont.lan", "port": 23, "username": "admin"})
    settings.save()

    stored = json.loads(path.read_text(encoding="utf-8"))
    assert set(stored) == set(Settings.DEFAULTS)
    assert stored["username"] == "admin"

    reloaded = Settings(path)
    assert reloaded.values["host"] == "ont.lan"


def test_settings_ignores_corrupt_file(tmp_path) -> None:
    path = tmp_path / "settings.json"
    path.write_text("{ not json", encoding="utf-8")
    assert Settings(path).values["host"] == Settings.DEFAULTS["host"]


def test_card_reports_absent_values_as_not_available(qapp) -> None:
    _app, _window = qapp
    card = Card("Model")
    card.set_value(None)
    texts = [label.text() for label in card.findChildren(QLabel)]
    assert "NOT AVAILABLE" in texts


# ------------------------------------------------------------------ threading
def test_task_emits_successful_result(qapp) -> None:
    _app, _window = qapp
    received: list[object] = []
    task = Task(lambda: 7)
    task.succeeded.connect(received.append)
    task.run()
    assert received == [7]


def test_task_converts_exceptions_into_errors(qapp) -> None:
    _app, _window = qapp
    errors: list[str] = []
    task = Task(lambda: 1 / 0)
    task.failed.connect(errors.append)
    task.run()
    assert errors and "ZeroDivisionError" in errors[0]


def test_task_error_payload_is_redacted(qapp) -> None:
    _app, _window = qapp
    errors: list[str] = []

    def boom() -> None:
        raise RuntimeError(f"{CRED_ATTR}=leak-me")

    task = Task(boom)
    task.failed.connect(errors.append)
    task.run()
    assert errors and "leak-me" not in errors[0]


# ------------------------------------------------------------------ no I/O
def test_construction_opens_no_sockets(qapp, monkeypatch) -> None:
    _app, _window = qapp

    def _forbidden(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("network access attempted while building the window")

    monkeypatch.setattr(socket, "create_connection", _forbidden)
    monkeypatch.setattr(socket.socket, "connect", _forbidden)
    window = MainWindow()
    try:
        assert window.client is None
        assert window.stack.count() == len(NAV_ENTRIES)
    finally:
        window.close()
