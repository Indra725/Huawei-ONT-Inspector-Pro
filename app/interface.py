"""PySide6 desktop interface for Universal ONT Inspector Pro.

Threading model: every operation that can block on I/O (TCP connect, login,
command execution, hashing a large file) runs inside a Task QThread. The GUI
thread only touches widgets, so the window stays responsive and a wedged device
cannot freeze the application.

Credential handling: the credential field is write-only with echo masking, its
value is used once for the login attempt and the widget is cleared afterwards.
Nothing is persisted, and no widget ever renders credential material.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Callable

from PySide6.QtCore import Qt, QThread, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QIcon, QTextOption
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QScrollArea,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from . import APP_NAME, APP_PUBLISHER, DEV_CONTACT, DEV_WHATSAPP_URL, __version__
from .accounts import AccountError, AccountStore, is_dev_username
from .backup_manager import CONFIRM_TOKEN, BackupError, BackupManager
from .command_catalog import BRANDS, CatalogCommand, commands_for, save_command
from .config_reader import read_config
from .lan_devices import render_devices, scan_lan
from .updater import check_update

def _wrap_text_edit(edit):
    """Wrap long unspaced tokens; scrollbars appear only when needed."""
    edit.setLineWrapMode(type(edit).WidgetWidth)
    edit.setWordWrapMode(QTextOption.WrapAnywhere)
    edit.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
    edit.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
    return edit

from .config_analyzer import (
    CONFIG_PATH,
    TARGET_SECTION,
    analyze_config,
    describe_backup_requirement,
    detect_format,
    file_metadata,
)
from .device_detector import CLI_COMMANDS, identify_command_results, read_only_commands
from .diagnostics import (
    NOT_TESTED,
    collect,
    render_report,
    run_recovery,
)
from .hash_analyzer import HashAnalyzer, compare_hashes, is_sha256_hex
from .logging_setup import app_data_dir, get_logger
from .security import Secret, ValidationError, redact, sanitize_console_text
from .telnet_manager import (
    DEFAULT_HOST,
    TelnetAuthError,
    TelnetClient,
    TelnetConfig,
    TelnetError,
    probe_tcp,
)
from .theme import PALETTE, STYLESHEET, chip_style

_log = get_logger("gui")

# --------------------------------------------------------------------------- #
# Full manual terminal (like Termux)
# --------------------------------------------------------------------------- #
_PROMPT_NEEDLES = (b"WAP>", b"WAP#", b"WAP(Dopra Linux)", b"#", b">", b"$")


def send_terminal_line(client: Any, line: str, timeout: float = 10.0) -> str:
    """Send any line the operator typed, exactly as typed, after manual login.

    No read-only filtering: the operator's own credentials, their device,
    their command. Output is returned as-is (sanitised only for display).
    An empty line sends a bare Enter for interactive prompts/sub-menus.
    """
    if "\x00" in line:
        raise ValidationError("command must not contain NUL")
    with client._lock:  # same lock execute() uses; core module unchanged
        if client._sock is None or not client.session.authenticated:
            raise TelnetError("not authenticated")
        client._buffer.clear()
        client._send(line.encode("utf-8") + b"\r\n")
        _index, text = client.wait_for(_PROMPT_NEEDLES, timeout)
        client._buffer.clear()
    return sanitize_console_text(text, 200_000)


def send_ctrl_c(client: Any, timeout: float = 5.0) -> str:
    """Send Ctrl-C (0x03) to interrupt a running command; return output."""
    with client._lock:
        if client._sock is None or not client.session.authenticated:
            raise TelnetError("not authenticated")
        client._buffer.clear()
        client._send(b"\x03")
        _index, text = client.wait_for(_PROMPT_NEEDLES, timeout)
        client._buffer.clear()
    return sanitize_console_text(text, 200_000)


def _last_output_block(text: str) -> str:
    """Blok terakhir output terminal: mulai dari perintah '$ ...' terakhir."""
    marker = text.rfind("$ ")
    # Console lines carry a [HH:MM:SS] stamp before the '$'.
    block = text[marker:] if marker >= 0 else text
    return block.strip()


NAV_ENTRIES = (
    "Dashboard",
    "Telnet Manager",
    "Device Information",
    "Configuration Inspector",
    "SHA-256 Analyzer",
    "Backup Manager",
    "Network Diagnostics",
    "Perangkat Terhubung",
    "Access Recovery",
    "Application Settings",
    "About",
)


# --------------------------------------------------------------------------- utils
class Task(QThread):
    """Run a callable off the GUI thread and report back through signals."""

    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, function: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
        super().__init__()
        self._function = function
        self._args = args
        self._kwargs = kwargs

    def run(self) -> None:  # noqa: D102 - Qt entry point
        try:
            result = self._function(*self._args, **self._kwargs)
        except Exception as exc:  # noqa: BLE001 - converted into a signal payload
            _log.warning("task failed: %s", exc)
            self.failed.emit(redact(f"{exc.__class__.__name__}: {exc}"))
            return
        self.succeeded.emit(result)


class Settings:
    """Non-secret application preferences.

    Credentials are deliberately absent from this schema and are never written
    to disk by any code path in the application.
    """

    DEFAULTS: dict[str, Any] = {
        "host": DEFAULT_HOST,
        "port": 23,
        "username": "",
        "timeout": 8.0,
        "retries": 1,
        "web_port": 80,
        "auto_probe": True,
        "allow_shell_commands": False,
    }

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or (app_data_dir() / "settings.json")
        self.values: dict[str, Any] = dict(self.DEFAULTS)
        self.load()

    def load(self) -> None:
        if not self.path.is_file():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            _log.warning("settings unreadable, using defaults: %s", exc)
            return
        if not isinstance(data, dict):
            return
        for key, default in self.DEFAULTS.items():
            if key in data and isinstance(data[key], type(default)):
                self.values[key] = data[key]

    def save(self) -> None:
        payload = {key: self.values.get(key, default) for key, default in self.DEFAULTS.items()}
        temp = self.path.with_suffix(".tmp")
        temp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(temp, self.path)



def _make_labels_selectable(root: QWidget) -> None:
    """Every label text can be selected and copied with Ctrl+C."""
    for label in root.findChildren(QLabel):
        label.setTextInteractionFlags(
            Qt.TextSelectableByMouse | Qt.TextSelectableByKeyboard)


def _copy_paste_row(get_text, set_text=None) -> QHBoxLayout:
    """SALIN (and TEMPEL when editable) buttons for an output/input widget."""
    row = QHBoxLayout()
    status = QLabel("")
    copy_button = QPushButton("SALIN")

    def _copy() -> None:
        QApplication.clipboard().setText(get_text())
        status.setText("tersalin")

    copy_button.clicked.connect(_copy)
    row.addWidget(copy_button)
    if set_text is not None:
        paste_button = QPushButton("TEMPEL")

        def _paste() -> None:
            set_text(QApplication.clipboard().text())
            status.setText("tertempel")

        paste_button.clicked.connect(_paste)
        row.addWidget(paste_button)
    row.addWidget(status)
    row.addStretch(1)
    return row


class Card(QFrame):
    """Small metric card used on the dashboard and device pages."""

    def __init__(self, title: str, value: str = "NOT AVAILABLE") -> None:
        super().__init__()
        self.setObjectName("Card")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(6)
        self._title = QLabel(title.upper())
        self._title.setObjectName("CardTitle")
        self._value = QLabel(value)
        self._value.setObjectName("CardValue")
        self._value.setWordWrap(True)
        layout.addWidget(self._title)
        layout.addWidget(self._value)

    def set_value(self, value: object) -> None:
        text = str(value) if value not in (None, "", []) else "NOT AVAILABLE"
        self._value.setText(sanitize_console_text(text, 400))


class Page(QWidget):
    """Base page with a consistent header."""

    def __init__(self, title: str, subtitle: str = "") -> None:
        super().__init__()
        outer = QVBoxLayout(self)
        outer.setContentsMargins(22, 18, 22, 18)
        outer.setSpacing(12)
        heading = QLabel(title)
        heading.setObjectName("PageTitle")
        outer.addWidget(heading)
        if subtitle:
            sub = QLabel(subtitle)
            sub.setObjectName("PageSubtitle")
            sub.setWordWrap(True)
            outer.addWidget(sub)
        self.body = QVBoxLayout()
        self.body.setSpacing(12)
        outer.addLayout(self.body, 1)


def _make_table(headers: list[str]) -> QTableWidget:
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.verticalHeader().setVisible(False)
    table.setAlternatingRowColors(True)
    table.setEditTriggers(QTableWidget.NoEditTriggers)
    table.setSelectionBehavior(QTableWidget.SelectItems)
    table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
    return table


def _fill_table(table: QTableWidget, rows: list[list[str]]) -> None:
    table.setRowCount(0)
    for row_index, row in enumerate(rows):
        table.insertRow(row_index)
        for column, value in enumerate(row):
            table.setItem(row_index, column, QTableWidgetItem(str(value)))


# --------------------------------------------------------------------------- pages
class DashboardPage(Page):
    """Operator landing page with live state cards."""

    def __init__(self, window: "MainWindow") -> None:
        super().__init__(
            "Dashboard",
            "Inspection overview. Values reflect only what the connected device "
            "actually reported; unobserved fields stay NOT AVAILABLE.",
        )
        self.window = window
        grid = QGridLayout()
        grid.setSpacing(10)
        self.cards = {
            "connection": Card("Connection", "DISCONNECTED"),
            "model": Card("Device model"),
            "firmware": Card("Firmware"),
            "privilege": Card("Reported privilege"),
            "section": Card(f"{TARGET_SECTION}"),
            "backups": Card("Stored backups", "0"),
        }
        for index, card in enumerate(self.cards.values()):
            grid.addWidget(card, index // 3, index % 3)
        self.body.addLayout(grid)

        target = QFrame()
        target.setObjectName("Card")
        target_form = QFormLayout(target)
        target_form.setContentsMargins(14, 12, 14, 12)
        self.host_edit = QLineEdit(str(window.settings.values["host"]))
        self.host_edit.textChanged.connect(self._on_host_changed)
        target_form.addRow("IP / host ONT", self.host_edit)
        self.router_type_combo = QComboBox()
        self.router_type_combo.addItems(list(BRANDS))
        self.router_type_combo.setCurrentText(window.router_type)
        self.router_type_combo.currentTextChanged.connect(window.set_router_type)
        target_form.addRow("Type router", self.router_type_combo)
        hint = QLabel("Type router dipakai bersama untuk katalog perintah "
                      "Telnet dan petunjuk merek pembaca config.")
        hint.setWordWrap(True)
        hint.setObjectName("PageSubtitle")
        target_form.addRow(hint)
        self.body.addWidget(target)

        notice = QFrame()
        notice.setObjectName("Card")
        notice_layout = QVBoxLayout(notice)
        notice_layout.setContentsMargins(14, 12, 14, 12)
        title = QLabel("AUTHORIZED USE ONLY")
        title.setObjectName("CardTitle")
        body = QLabel(
            "This tool inspects, diagnoses and backs up ONT devices you are authorised to "
            "administer, using credentials issued to you. It does not bypass authentication, "
            "replace credential digests, or escalate privileges. Administrative access that "
            "was not provisioned for you must be requested from your ISP or the vendor.\n\n"
            "Workflow: 1) connect in Telnet Manager, 2) read Device Information, "
            "3) create a backup before inspecting the configuration, 4) export diagnostics "
            "when escalating to support."
        )
        body.setWordWrap(True)
        body.setObjectName("PageSubtitle")
        notice_layout.addWidget(title)
        notice_layout.addWidget(body)
        self.body.addWidget(notice)

        refresh = QPushButton("Refresh dashboard")
        refresh.clicked.connect(self.refresh)
        self.body.addWidget(refresh, 0, Qt.AlignLeft)
        self.body.addStretch(1)
        self.refresh()

    def _on_host_changed(self, text: str) -> None:
        telnet = getattr(self.window, "telnet_page", None)
        if telnet is not None and telnet.host.text() != text:
            telnet.host.setText(text)

    def refresh(self) -> None:
        state = self.window
        session = state.client.session if state.client else None
        connected = bool(session and session.connected)
        self.cards["connection"].set_value(
            f"CONNECTED {session.host}:{session.port}" if connected else "DISCONNECTED"
        )
        identity = state.identity
        self.cards["model"].set_value(identity.model if identity else None)
        self.cards["firmware"].set_value(identity.firmware_version if identity else None)
        self.cards["privilege"].set_value(
            session.privilege if connected and session.authenticated else None
        )
        report = state.config_report
        self.cards["section"].set_value(
            None if report is None else ("PRESENT" if report.target_section_present else "ABSENT")
        )
        try:
            self.cards["backups"].set_value(len(state.backups.history()))
        except OSError:
            self.cards["backups"].set_value("unavailable")


class TelnetPage(Page):
    """Connection manager, console and manual command entry."""

    def __init__(self, window: "MainWindow") -> None:
        super().__init__(
            "Telnet Manager",
            "Connect with credentials issued to you. The credential is used once and "
            "is not stored on disk or written to the log.",
        )
        self.window = window
        form = QFormLayout()
        form.setSpacing(8)
        self.host = QLineEdit(window.settings.values["host"])
        self.port = QSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(int(window.settings.values["port"]))
        self.username = QLineEdit(str(window.settings.values["username"]))
        self.username.setPlaceholderText("authorized management username")
        self.credential = QLineEdit()
        self.credential.setEchoMode(QLineEdit.Password)
        self.credential.setPlaceholderText("used once, never stored")
        self.timeout = QDoubleSpinBox()
        self.timeout.setRange(1.0, 120.0)
        self.timeout.setSingleStep(1.0)
        self.timeout.setValue(float(window.settings.values["timeout"]))
        self.retries = QSpinBox()
        self.retries.setRange(0, 5)
        self.retries.setValue(int(window.settings.values["retries"]))
        form.addRow("Host", self.host)
        form.addRow("Telnet port", self.port)
        form.addRow("Username", self.username)
        form.addRow("Credential", self.credential)
        form.addRow("Timeout (s)", self.timeout)
        form.addRow("Retries", self.retries)
        self.body.addLayout(form)

        buttons = QHBoxLayout()
        self.connect_button = QPushButton("Connect")
        self.connect_button.setObjectName("Primary")
        self.connect_button.clicked.connect(self.connect)
        self.disconnect_button = QPushButton("Disconnect")
        self.disconnect_button.clicked.connect(self.disconnect)
        self.rescan_button = QPushButton("Re-run identification")
        self.rescan_button.clicked.connect(self.rescan)
        buttons.addWidget(self.connect_button)
        buttons.addWidget(self.disconnect_button)
        buttons.addWidget(self.rescan_button)
        buttons.addStretch(1)
        self.body.addLayout(buttons)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)
        self.body.addWidget(self.progress)

        self.status = QLabel("DISCONNECTED")
        self.status.setObjectName("StatusChip")
        self.status.setStyleSheet(chip_style("idle"))
        self.body.addWidget(self.status, 0, Qt.AlignLeft)

        self.console = _wrap_text_edit(QPlainTextEdit())
        self.console.setObjectName("Console")
        self.console.setReadOnly(True)
        self.console.setMaximumBlockCount(20000)
        self.console.setPlaceholderText("session output")
        self.body.addWidget(self.console, 1)

        copy_row = QHBoxLayout()
        self.copy_output_button = QPushButton("SALIN OUTPUT")
        self.copy_output_button.clicked.connect(
            lambda: self._copy_console_output(False))
        self.copy_block_button = QPushButton("SALIN BLOK TERAKHIR")
        self.copy_block_button.clicked.connect(
            lambda: self._copy_console_output(True))
        self.copy_status = QLabel("")
        copy_row.addWidget(self.copy_output_button)
        copy_row.addWidget(self.copy_block_button)
        copy_row.addWidget(self.copy_status)
        copy_row.addStretch(1)
        self.body.addLayout(copy_row)

        command_row = QHBoxLayout()
        self.command = QLineEdit()
        self.command.setPlaceholderText("terminal: type any command, e.g. display version")
        self.command.returnPressed.connect(self.send_command)
        self.send_button = QPushButton("Send")
        self.send_button.clicked.connect(self.send_command)
        self.paste_button = QPushButton("TEMPEL")
        self.paste_button.clicked.connect(self._paste_command)
        self.ctrl_c_button = QPushButton("Ctrl-C")
        self.ctrl_c_button.clicked.connect(self.send_ctrl_c_clicked)
        command_row.addWidget(self.command, 1)
        command_row.addWidget(self.send_button)
        command_row.addWidget(self.paste_button)
        command_row.addWidget(self.ctrl_c_button)
        self.body.addLayout(command_row)

        # Katalog perintah per merek: hanya tampil sesudah login berhasil.
        self.catalog_box = QFrame()
        self.catalog_box.setObjectName("Card")
        catalog_layout = QVBoxLayout(self.catalog_box)
        catalog_layout.addWidget(QLabel("Katalog Perintah Modem (sesudah login)"))
        brand_row = QHBoxLayout()
        brand_row.addWidget(QLabel("Merek modem"))
        self.brand_combo = QComboBox()
        self.brand_combo.addItems(list(BRANDS))
        self.brand_combo.setCurrentText(window.router_type)
        self.brand_combo.currentTextChanged.connect(window.set_router_type)
        brand_row.addWidget(self.brand_combo)
        save_btn = QPushButton("SIMPAN PERMANEN")
        save_btn.setObjectName("Primary")
        save_btn.clicked.connect(
            lambda: self._send_catalog_command(
                save_command(self.brand_combo.currentText()), True,
                "Simpan permanen konfigurasi modem."))
        brand_row.addWidget(save_btn)
        brand_row.addStretch(1)
        catalog_layout.addLayout(brand_row)
        warn = QLabel(
            "Tombol mengirim perintah ke sesi login ini. Perintah bertanda "
            "template sintaksnya beda antar model/firmware: cek parameter "
            "dan peringatan sebelum kirim. Ketik bebas tetap bisa di atas.")
        warn.setWordWrap(True)
        catalog_layout.addWidget(warn)
        self.catalog_scroll = QScrollArea()
        self.catalog_scroll.setWidgetResizable(True)
        self.catalog_scroll.setMaximumHeight(260)
        catalog_layout.addWidget(self.catalog_scroll)
        self._rebuild_catalog()
        self.catalog_box.setVisible(False)
        self.body.addWidget(self.catalog_box)

    def _rebuild_catalog(self) -> None:
        inner = QWidget()
        layout = QVBoxLayout(inner)
        current_group = None
        for cmd in commands_for(self.brand_combo.currentText()):
            if cmd.group != current_group:
                current_group = cmd.group
                head = QLabel(current_group)
                head.setObjectName("CardTitle")
                layout.addWidget(head)
            row = QHBoxLayout()
            title = cmd.label + (" [template]" if cmd.template else "")
            btn = QPushButton(title)
            row.addWidget(btn)
            row.addWidget(QLabel(cmd.template_text))
            fields: dict[str, QLineEdit] = {}
            for param in cmd.params:
                row.addWidget(QLabel(param.label))
                field = QLineEdit(param.default)
                field.setMaximumWidth(150)
                fields[param.name] = field
                row.addWidget(field)
            btn.clicked.connect(
                lambda _checked=False, c=cmd, f=fields: self._send_catalog_command(
                    c.render({k: v.text() for k, v in f.items()}), c.danger, c.note))
            row.addStretch(1)
            layout.addLayout(row)
            if cmd.note:
                note = QLabel(cmd.note)
                note.setWordWrap(True)
                layout.addWidget(note)
        layout.addStretch(1)
        self.catalog_scroll.setWidget(inner)

    def _send_catalog_command(self, command: str, danger: bool, note: str) -> None:
        client = self.window.client
        if client is None or not client.session.authenticated:
            QMessageBox.information(self, "Not connected", "Login Telnet dulu.")
            return
        if danger:
            answer = QMessageBox.question(
                self, "Konfirmasi perintah",
                f"Kirim perintah ini ke modem?\n\n{command}\n\n{note}")
            if answer != QMessageBox.Yes:
                return
        self.log(f"$ {command}")
        self.window.run_task(
            lambda: send_terminal_line(client, command),
            lambda output: self.log(output),
            self._on_failed,
        )

    # ------------------------------------------------------------- behaviour
    def log(self, message: str) -> None:
        stamp = time.strftime("%H:%M:%S")
        self.console.appendPlainText(f"[{stamp}] {sanitize_console_text(message, 8000)}")

    def _paste_command(self) -> None:
        self.command.setText(QApplication.clipboard().text().strip())
        self.command.setFocus()

    def _copy_console_output(self, last_block: bool) -> None:
        text = self.console.toPlainText()
        if last_block:
            text = _last_output_block(text)
        QApplication.clipboard().setText(text)
        self.copy_status.setText(
            "Blok terakhir tersalin." if last_block else "Seluruh output tersalin.")

    def _set_busy(self, busy: bool, text: str = "") -> None:
        self.progress.setVisible(busy)
        self.connect_button.setEnabled(not busy)
        self.send_button.setEnabled(not busy)
        self.status.setText(text or ("WORKING" if busy else "DISCONNECTED"))
        self.status.setStyleSheet(chip_style("accent" if busy else "idle"))

    def connect(self) -> None:
        try:
            config = TelnetConfig(
                host=self.host.text(),
                port=self.port.value(),
                timeout=self.timeout.value(),
                max_retries=self.retries.value(),
            )
            username = self.username.text().strip()
            if not username:
                raise ValidationError("username is required")
            secret = Secret(self.credential.text())
            if not secret:
                raise ValidationError("credential is required")
        except ValidationError as exc:
            QMessageBox.warning(self, "Invalid input", str(exc))
            return

        self.window.settings.values.update(
            {
                "host": config.host,
                "port": config.port,
                "username": username,
                "timeout": config.timeout,
                "retries": config.max_retries,
            }
        )
        try:
            self.window.settings.save()
        except OSError as exc:
            self.log(f"settings not saved: {exc}")

        credential_value = secret.reveal()
        secret.wipe()
        self.credential.clear()

        self._set_busy(True, "CONNECTING")
        self.log(f"connecting to {config.host}:{config.port} (timeout {config.timeout:g}s)")

        def work() -> dict[str, Any]:
            client = TelnetClient(config)
            client.connect()
            login = client.login(username, credential_value)
            if not login.authenticated:
                client.close()
                raise TelnetAuthError(login.detail or "device did not authenticate the session")
            results = client.execute_many(list(read_only_commands(login.privilege)))
            identity = identify_command_results(results)
            outputs = {result.command: result.output for result in results}
            return {
                "client": client,
                "login": login,
                "identity": identity,
                "outputs": outputs,
                "console": "\n".join(
                    f"$ {result.command}\n{result.output}" for result in results
                ),
            }

        self.window.run_task(work, self._on_connected, self._on_failed)

    def _on_connected(self, payload: dict[str, Any]) -> None:
        client: TelnetClient = payload["client"]
        login = payload["login"]
        self.window.attach_client(client)
        self.window.identity = payload["identity"]
        self.window.last_outputs = payload["outputs"]
        self._set_busy(False, f"AUTHENTICATED ({login.privilege})")
        self.catalog_box.setVisible(True)
        self.status.setStyleSheet(chip_style("ok"))
        self.log(f"authenticated; device reports privilege: {login.privilege}")
        if payload["console"]:
            self.log("identification output:\n" + payload["console"])
        self.window.refresh_views()

    def _on_failed(self, message: str) -> None:
        self._set_busy(False, "FAILED")
        self.status.setStyleSheet(chip_style("error"))
        self.log(f"error: {message}")
        QMessageBox.critical(self, "Connection failed", message)

    def disconnect(self) -> None:
        self.catalog_box.setVisible(False)
        self.window.detach_client()
        self._set_busy(False, "DISCONNECTED")
        self.log("disconnected")
        self.window.refresh_views()

    def rescan(self) -> None:
        client = self.window.client
        if client is None or not client.session.authenticated:
            QMessageBox.information(self, "Not connected", "Connect first.")
            return
        privilege = client.session.privilege
        self._set_busy(True, "SCANNING")

        def work() -> dict[str, Any]:
            results = client.execute_many(list(read_only_commands(privilege)))
            return {
                "identity": identify_command_results(results),
                "outputs": {result.command: result.output for result in results},
            }

        def done(payload: dict[str, Any]) -> None:
            self.window.identity = payload["identity"]
            self.window.last_outputs = payload["outputs"]
            self._set_busy(False, f"AUTHENTICATED ({privilege})")
            self.status.setStyleSheet(chip_style("ok"))
            self.log("identification re-run complete")
            self.window.refresh_views()

        self.window.run_task(work, done, self._on_failed)

    def send_command(self) -> None:
        text = self.command.text()
        client = self.window.client
        if client is None or not client.session.authenticated:
            QMessageBox.information(self, "Not connected", "Connect before sending commands.")
            return
        self.command.clear()
        self.log(f"$ {text}")

        def work() -> str:
            return send_terminal_line(client, text)

        def done(output: str) -> None:
            self.log(output)

        self.window.run_task(work, done, self._on_failed)

    def send_ctrl_c_clicked(self) -> None:
        client = self.window.client
        if client is None or not client.session.authenticated:
            QMessageBox.information(self, "Not connected", "Connect before sending commands.")
            return
        self.log("^C")
        self.window.run_task(
            lambda: send_ctrl_c(client),
            lambda output: self.log(output),
            self._on_failed,
        )


class DevicePage(Page):
    """Device identity, interfaces and reported management services."""

    def __init__(self, window: "MainWindow") -> None:
        super().__init__(
            "Device Information",
            "Only fields the device emitted are shown. Anything else is reported as "
            "NOT AVAILABLE instead of being inferred from the model name.",
        )
        self.window = window
        grid = QGridLayout()
        grid.setSpacing(10)
        self.cards = {
            "manufacturer": Card("Manufacturer"),
            "model": Card("Model"),
            "family": Card("Family"),
            "hardware": Card("Hardware version"),
            "firmware": Card("Firmware version"),
            "build": Card("Software build"),
            "uptime": Card("Uptime"),
            "serial": Card("Serial number"),
        }
        for index, card in enumerate(self.cards.values()):
            grid.addWidget(card, index // 4, index % 4)
        self.body.addLayout(grid)

        self.services = _make_table(["Management service", "Detected"])
        self.body.addWidget(QLabel("Management services observed in device output"))
        self.body.addWidget(self.services, 1)

        self.interfaces = _make_table(["Type", "Interface"])
        self.body.addWidget(QLabel("Interfaces"))
        self.body.addWidget(self.interfaces, 1)
        refresh = QPushButton("Refresh from last scan")
        refresh.clicked.connect(self.refresh)
        self.body.addWidget(refresh, 0, Qt.AlignLeft)
        self.body.addLayout(_copy_paste_row(lambda: "\n".join(
            f"{name}: {card._value.text()}"
            for name, card in self.cards.items())))
        self.refresh()

    def refresh(self) -> None:
        identity = self.window.identity
        if identity is None:
            for card in self.cards.values():
                card.set_value(None)
            _fill_table(self.services, [])
            _fill_table(self.interfaces, [])
            return
        self.cards["manufacturer"].set_value(identity.manufacturer)
        self.cards["model"].set_value(identity.model)
        self.cards["family"].set_value(identity.family)
        self.cards["hardware"].set_value(identity.hardware_version)
        self.cards["firmware"].set_value(identity.firmware_version)
        self.cards["build"].set_value(identity.software_build)
        self.cards["uptime"].set_value(identity.uptime)
        self.cards["serial"].set_value(identity.serial_number)
        _fill_table(self.services, [[name, "detected"] for name in identity.services])
        rows = [["LAN", name] for name in identity.lan_interfaces]
        rows += [["WAN", name] for name in identity.wan_interfaces]
        _fill_table(self.interfaces, rows)


class ConfigPage(Page):
    """Universal configuration inspector (Huawei/ZTE/FiberHome, PE)."""

    def __init__(self, window: "MainWindow") -> None:
        super().__init__(
            "Configuration Inspector",
            "Huawei / ZTE / FiberHome: .xml, .cnfg/.cfg, .bin, .exe. "
            "All values are shown exactly as stored, nothing hidden.",
        )
        self.window = window
        self.payload: bytes | None = None
        self.report = None

        path_row = QHBoxLayout()
        self.path = QLineEdit(CONFIG_PATH)
        browse = QPushButton("Open local file")
        browse.clicked.connect(self.open_file)
        self.brand = QComboBox()
        self.brand.addItem("Otomatis", "auto")
        self.brand.addItem("Huawei", "huawei")
        self.brand.addItem("ZTE", "zte")
        self.brand.addItem("FiberHome", "fiberhome")
        self.brand.setCurrentIndex(
            {"Huawei": 1, "ZTE": 2, "FiberHome": 3}.get(window.router_type, 0))
        self.brand.currentIndexChanged.connect(self._on_brand_changed)
        path_row.addWidget(QLabel("Merek router"))
        path_row.addWidget(self.brand)
        path_row.addWidget(QLabel("Configuration path"))
        path_row.addWidget(self.path, 1)
        path_row.addWidget(browse)
        self.body.addLayout(path_row)

        buttons = QHBoxLayout()
        self.check_button = QPushButton("Check file metadata")
        self.check_button.clicked.connect(self.check_file)
        self.read_button = QPushButton("Read from session (cat)")
        self.read_button.clicked.connect(self.read_from_session)
        self.analyze_button = QPushButton("Analyze payload")
        self.analyze_button.setObjectName("Primary")
        self.analyze_button.clicked.connect(self.analyze)
        self.backup_button = QPushButton("Create backup")
        self.backup_button.clicked.connect(self.backup_now)
        for button in (self.check_button, self.read_button, self.analyze_button, self.backup_button):
            buttons.addWidget(button)
        buttons.addStretch(1)
        self.body.addLayout(buttons)

        self.state = QLabel("NO PAYLOAD LOADED")
        self.state.setObjectName("StatusChip")
        self.state.setStyleSheet(chip_style("idle"))
        self.body.addWidget(self.state, 0, Qt.AlignLeft)

        self.notes = _wrap_text_edit(QPlainTextEdit())
        self.notes.setReadOnly(True)
        self.notes.setMaximumBlockCount(200000)
        self.notes.setPlaceholderText("format detection, safety-gate notes and section analysis")
        self.body.addWidget(self.notes, 1)
        self.body.addLayout(_copy_paste_row(
            self.notes.toPlainText,
            lambda text: self.notes.setPlainText(text)))

        self.accounts = _make_table(
            ["Instance", "Username", "Classification", "Status", "Completeness", "Basis"]
        )
        self.body.addWidget(QLabel(f"{TARGET_SECTION} accounts (all values as stored)"))
        self.body.addWidget(self.accounts, 1)

        self.body.addWidget(QLabel(describe_backup_requirement()))

    def _on_brand_changed(self, _index: int) -> None:
        self.window.set_router_type(
            {"auto": "Umum", "huawei": "Huawei", "zte": "ZTE",
             "fiberhome": "FiberHome"}.get(self.brand.currentData() or "auto", "Umum"))

    # ------------------------------------------------------------- behaviour
    def _append(self, text: str) -> None:
        # Chunked so a full config/PE dump is shown without truncation.
        for start in range(0, max(len(text), 1), 20000):
            self.notes.appendPlainText(
                sanitize_console_text(text[start:start + 20000], 20000))

    def open_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Open configuration file", "",
            "Config / EXE (*.xml *.cnfg *.cfg *.bin *.exe *.dll *.html);;All files (*.*)")
        if not path:
            return
        self.path.setText(path)
        try:
            raw = Path(path).read_bytes()
        except OSError as exc:
            QMessageBox.critical(self, "Read failed", str(exc))
            return
        self.payload = raw
        self.state.setText(f"PAYLOAD LOADED ({len(raw)} bytes)")
        self.state.setStyleSheet(chip_style("accent"))
        self._append(f"loaded {path} ({len(raw)} bytes)")

    def check_file(self) -> None:
        client = self.window.client
        target = self.path.text().strip()
        if not target:
            QMessageBox.warning(self, "Missing path", "Provide a configuration path.")
            return
        if client is None or not client.session.authenticated:
            QMessageBox.information(self, "Not connected", "Connect in Telnet Manager first.")
            return

        def work() -> Any:
            return client.execute(f"ls -l {target}")

        def done(result: Any) -> None:
            text = sanitize_console_text(result.output, 8000)
            self._append(f"$ ls -l {target}\n{text or '(no output)'}")
            if not text.strip():
                self.state.setText("METADATA NOT AVAILABLE")
                self.state.setStyleSheet(chip_style("warn"))

        self.window.run_task(work, done, lambda message: QMessageBox.critical(self, "Error", message))

    def read_from_session(self) -> None:
        client = self.window.client
        target = self.path.text().strip()
        if client is None or not client.session.authenticated:
            QMessageBox.information(self, "Not connected", "Connect in Telnet Manager first.")
            return
        if client.session.privilege != "privileged-shell":
            QMessageBox.information(
                self,
                "Privilege insufficient",
                "The device reported a non-privileged prompt. Reading the configuration "
                "file requires permissions granted to your account by the vendor; this "
                "application will not attempt to escalate them.",
            )
            self.state.setText("READ NOT PERMITTED BY DEVICE")
            self.state.setStyleSheet(chip_style("warn"))
            return

        def work() -> Any:
            return client.execute(f"cat {target}", timeout=30.0)

        def done(result: Any) -> None:
            text = sanitize_console_text(result.output, 200_000)
            if not text.strip():
                self._append("config read returned no data")
                self.state.setText("READ RETURNED NO DATA")
                self.state.setStyleSheet(chip_style("warn"))
                return
            binary_signal = detect_format(text.encode("utf-8", errors="replace"))
            self.payload = text.encode("utf-8", errors="replace")
            self.state.setText(f"PAYLOAD READ ({len(self.payload)} bytes)")
            self.state.setStyleSheet(chip_style("accent"))
            self._append(
                f"read {len(self.payload)} bytes over the session; "
                f"detected container: {binary_signal.label}\n"
                "note: binary or compressed configurations are not reliably readable over a "
                "text session; prefer an authorised download instead."
            )

        self.window.run_task(work, done, lambda message: QMessageBox.critical(self, "Error", message))

    def analyze(self) -> None:
        if not self.payload:
            QMessageBox.information(self, "No payload", "Load or read a configuration first.")
            return
        payload = self.payload
        document = read_config(payload, name=Path(self.path.text()).name,
                               brand=self.brand.currentData() or "auto")
        self._append(document.render(Path(self.path.text()).name))
        xml_payload = (document.xml_text or "").encode("utf-8")
        if not xml_payload:
            self.state.setText(f"READ ({document.brand}: {document.format_label})")
            self.state.setStyleSheet(chip_style("ok"))
            return
        try:
            report = analyze_config(xml_payload, name=Path(self.path.text()).name or "hw_ctree.xml")
        except (ValidationError, ValueError) as exc:
            QMessageBox.critical(self, "Analysis failed", redact(str(exc)))
            return
        self.report = report
        self.window.config_report = report

        info = report.format_info
        self._append(
            "format: {label}\nreadable: {readable}\nsize: {size} bytes\nentropy: {entropy:.3f}".format(
                label=info.label if info else "unknown",
                readable=info.readable if info else False,
                size=info.size_bytes if info else 0,
                entropy=info.entropy if info else 0.0,
            )
        )
        if report.summary:
            self._append(
                f"root element: {report.summary.root_tag}\n"
                f"elements: {report.summary.element_count}\n"
                f"max depth: {report.summary.max_depth}\n"
                f"sections: {', '.join(report.sections[:20]) or '(none)'}"
            )
        for note in report.notes:
            self._append(f"note: {note}")
        self._append(f"credential attributes shown: {report.credential_attributes}")
        for account in report.accounts:
            for key, value in account.attributes.items():
                self._append(f"{account.username} {key} = {value}")
        self._append("--- all elements (values exactly as stored) ---")
        for entry in report.entries:
            attrs = " ".join(f'{k}="{v}"' for k, v in entry.get("attributes", {}).items())
            text = entry.get("text", "")
            self._append(f"<{entry.get('tag', '')} {attrs}>" + (f" {text}" if text else ""))

        _fill_table(
            self.accounts,
            [
                [
                    account.instance_label,
                    account.username,
                    account.classification,
                    account.status,
                    account.completeness,
                    account.basis,
                ]
                for account in report.accounts
            ],
        )
        self.state.setText(
            f"ANALYZED ({TARGET_SECTION}: {'PRESENT' if report.target_section_present else 'ABSENT'})"
        )
        self.state.setStyleSheet(chip_style("ok" if report.target_section_present else "warn"))
        self.window.refresh_views()

    def backup_now(self) -> None:
        if not self.payload:
            QMessageBox.information(self, "No payload", "Load or read a configuration first.")
            return
        identity = self.window.identity
        device = {
            "host": self.window.client.session.host if self.window.client else "",
            "model": (identity.model if identity else None) or "unknown",
            "firmware": (identity.firmware_version if identity else None) or "unknown",
            "source_path": self.path.text().strip(),
        }
        try:
            record = self.window.backups.create(
                self.payload,
                label="hw_ctree",
                device=device,
                note="created from Configuration Inspector",
            )
        except BackupError as exc:
            QMessageBox.critical(self, "Backup failed", str(exc))
            return
        self._append(f"backup created: {record.backup_id} (sha256 {record.sha256[:16]}...)")
        QMessageBox.information(
            self,
            "Backup created",
            f"Backup {record.backup_id} stored with SHA-256 manifest.\n"
            "The device copy was not modified.",
        )
        self.window.refresh_views()


class HashPage(Page):
    """Standalone SHA-256 analyzer."""

    def __init__(self, window: "MainWindow") -> None:
        super().__init__(
            "SHA-256 Analyzer",
            "Digest computation and comparison only. This tool cannot derive, replace "
            "or upload device authentication digests.",
        )
        self.window = window
        self.analyzer = HashAnalyzer()

        self.text_input = _wrap_text_edit(QPlainTextEdit())
        self.text_input.setPlaceholderText("text to hash")
        self.text_input.setMaximumHeight(120)
        self.body.addWidget(QLabel("Text"))
        self.body.addWidget(self.text_input)
        self.body.addLayout(_copy_paste_row(
            self.text_input.toPlainText,
            lambda text: self.text_input.setPlainText(text)))

        row = QHBoxLayout()
        hash_text_button = QPushButton("Hash text")
        hash_text_button.setObjectName("Primary")
        hash_text_button.clicked.connect(self.hash_text)
        hash_file_button = QPushButton("Hash file")
        hash_file_button.clicked.connect(self.hash_file)
        export_json = QPushButton("Export JSON")
        export_json.clicked.connect(lambda: self.export("json"))
        export_csv = QPushButton("Export CSV")
        export_csv.clicked.connect(lambda: self.export("csv"))
        for button in (hash_text_button, hash_file_button, export_json, export_csv):
            row.addWidget(button)
        row.addStretch(1)
        self.body.addLayout(row)

        compare_row = QHBoxLayout()
        self.left = QLineEdit()
        self.left.setPlaceholderText("first SHA-256 digest")
        self.right = QLineEdit()
        self.right.setPlaceholderText("second SHA-256 digest")
        compare_button = QPushButton("Compare")
        compare_button.clicked.connect(self.compare)
        compare_row.addWidget(self.left, 1)
        compare_row.addWidget(self.right, 1)
        compare_row.addWidget(compare_button)
        self.body.addLayout(compare_row)

        self.verdict = QLabel("")
        self.verdict.setWordWrap(True)
        self.body.addWidget(self.verdict)
        self.body.addLayout(_copy_paste_row(lambda: self.verdict.text()))

        self.table = _make_table(["Kind", "Label", "SHA-256", "Bytes"])
        self.body.addWidget(self.table, 1)
        self._sync()

    def _sync(self) -> None:
        _fill_table(
            self.table,
            [[item.kind, item.label, item.digest, str(item.size_bytes)] for item in self.analyzer.results],
        )

    def hash_text(self) -> None:
        text = self.text_input.toPlainText()
        if not text:
            QMessageBox.information(self, "Empty input", "Provide text to hash.")
            return
        try:
            result = self.analyzer.add_text("pasted text", text)
        except ValidationError as exc:
            QMessageBox.critical(self, "Hashing failed", str(exc))
            return
        self._sync()
        self.verdict.setText(f"SHA-256: {result.digest}")

    def hash_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select file to hash")
        if not path:
            return

        def work() -> Any:
            return self.analyzer.add_file(path)

        def done(result: Any) -> None:
            self._sync()
            self.verdict.setText(f"SHA-256 ({result.label}): {result.digest} ({result.size_bytes} bytes)")

        self.window.run_task(work, done, lambda message: QMessageBox.critical(self, "Hashing failed", message))

    def compare(self) -> None:
        result = compare_hashes(self.left.text(), self.right.text())
        colour = PALETTE["ok"] if result.match else PALETTE["error"]
        self.verdict.setStyleSheet(f"color: {colour};")
        self.verdict.setText(("MATCH: " if result.match else "NO MATCH: ") + result.note)

    def export(self, fmt: str) -> None:
        if not self.analyzer.results:
            QMessageBox.information(self, "Nothing to export", "Compute at least one digest first.")
            return
        suffix = "json" if fmt == "json" else "csv"
        path, _ = QFileDialog.getSaveFileName(self, "Export digests", f"sha256-results.{suffix}")
        if not path:
            return
        try:
            target = (
                self.analyzer.export_json(path) if fmt == "json" else self.analyzer.export_csv(path)
            )
        except OSError as exc:
            QMessageBox.critical(self, "Export failed", str(exc))
            return
        self.verdict.setText(f"exported {len(self.analyzer.results)} records to {target}")


class BackupPage(Page):
    """Backup history, integrity verification and guarded deletion."""

    def __init__(self, window: "MainWindow") -> None:
        super().__init__(
            "Backup Manager",
            "Backups are local artefacts with SHA-256 manifests. Restore stages a verified "
            "copy for an authorised vendor procedure and never overwrites an existing file.",
        )
        self.window = window
        self.history_table = _make_table(
            ["Backup ID", "Label", "Created", "Bytes", "SHA-256", "Model"]
        )
        self.body.addWidget(self.history_table, 1)

        self.verify_label = QLabel("")
        self.verify_label.setWordWrap(True)
        self.body.addWidget(self.verify_label)
        self.body.addLayout(_copy_paste_row(lambda: self.verify_label.text()))

        buttons = QHBoxLayout()
        refresh = QPushButton("Refresh history")
        refresh.clicked.connect(self.refresh)
        verify = QPushButton("Verify selected")
        verify.clicked.connect(self.verify_selected)
        stage = QPushButton("Stage restore copy")
        stage.clicked.connect(self.stage_restore)
        export = QPushButton("Export index")
        export.clicked.connect(self.export_index)
        clear = QPushButton("Clear history")
        clear.setObjectName("Danger")
        clear.clicked.connect(self.clear_history)
        for button in (refresh, verify, stage, export, clear):
            buttons.addWidget(button)
        buttons.addStretch(1)
        self.body.addLayout(buttons)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)
        self.body.addWidget(self.progress)
        self.refresh()

    def refresh(self) -> None:
        try:
            records = self.window.backups.history()
        except OSError as exc:
            self.verify_label.setText(f"history unavailable: {exc}")
            return
        _fill_table(
            self.history_table,
            [
                [
                    record.backup_id,
                    record.label,
                    record.created_at_text,
                    str(record.size_bytes),
                    record.sha256[:32] + "...",
                    str(record.device.get("model", "unknown")),
                ]
                for record in records
            ],
        )
        self.verify_label.setText(f"{len(records)} backup(s) in {self.window.backups.root}")

    def _selected_id(self) -> str | None:
        row = self.history_table.currentRow()
        if row < 0:
            QMessageBox.information(self, "No selection", "Select a backup row first.")
            return None
        item = self.history_table.item(row, 0)
        return item.text() if item else None

    def verify_selected(self) -> None:
        backup_id = self._selected_id()
        if not backup_id:
            return
        ok, message = self.window.backups.verify(backup_id)
        self.verify_label.setStyleSheet(f"color: {PALETTE['ok'] if ok else PALETTE['error']};")
        self.verify_label.setText(f"{backup_id}: {message}")

    def stage_restore(self) -> None:
        backup_id = self._selected_id()
        if not backup_id:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Stage verified copy", f"{backup_id}-restore.bin")
        if not path:
            return
        try:
            target = self.window.backups.stage_restore(backup_id, path)
        except BackupError as exc:
            QMessageBox.critical(self, "Restore staging failed", str(exc))
            return
        QMessageBox.information(
            self,
            "Copy staged",
            f"Verified copy written to {target}.\n\n"
            "Apply it only through an authorised vendor procedure. The device was not "
            "contacted and no existing file was overwritten.",
        )

    def export_index(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export backup index", "backup-index.json")
        if not path:
            return
        try:
            target = self.window.backups.export_index(path)
        except OSError as exc:
            QMessageBox.critical(self, "Export failed", str(exc))
            return
        self.verify_label.setText(f"index exported to {target}")

    def clear_history(self) -> None:
        answer = QMessageBox.question(
            self,
            "Delete all backups",
            "This permanently deletes every stored backup directory.\n"
            "Type-confirmed deletion only. Continue?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            return
        token, ok = _prompt_text(
            self,
            "Confirmation required",
            f"Type {CONFIRM_TOKEN} to confirm deletion:",
        )
        if not ok:
            return
        try:
            removed = self.window.backups.clear_history(token.strip())
        except BackupError as exc:
            QMessageBox.critical(self, "Deletion refused", str(exc))
            return
        self.refresh()
        self.verify_label.setText(f"removed {removed} backup director(ies)")
        self.window.refresh_views()


class DiagnosticsPage(Page):
    """Read-only ONT diagnostics."""

    def __init__(self, window: "MainWindow") -> None:
        super().__init__(
            "Network Diagnostics",
            "Read-only collection. Fields the device did not report are marked "
            "UNAVAILABLE or NOT TESTED rather than guessed.",
        )
        self.window = window
        self.fields: list[Any] = []
        row = QHBoxLayout()
        run_button = QPushButton("Collect diagnostics")
        run_button.setObjectName("Primary")
        run_button.clicked.connect(self.collect_now)
        export_button = QPushButton("Export report")
        export_button.clicked.connect(self.export)
        row.addWidget(run_button)
        row.addWidget(export_button)
        row.addStretch(1)
        self.body.addLayout(row)

        self.table = _make_table(["Metric", "Value", "Status", "Source"])
        self.body.addWidget(self.table, 1)
        self.note = QLabel("")
        self.note.setWordWrap(True)
        self.note.setObjectName("PageSubtitle")
        self.body.addWidget(self.note)
        self.body.addLayout(_copy_paste_row(lambda: self.note.text()))

    def collect_now(self) -> None:
        client = self.window.client
        if client is None or not client.session.authenticated:
            QMessageBox.information(self, "Not connected", "Connect in Telnet Manager first.")
            return
        outputs = dict(self.window.last_outputs or {})
        privilege = client.session.privilege
        extra = (
            ("display optical-module-info", "display wan-info", "display pppoe-info")
            if privilege != "privileged-shell"
            else ("cat /proc/net/dev", "ifconfig")
        )

        def work() -> Any:
            for command in extra:
                try:
                    result = client.execute(command, timeout=10.0)
                except TelnetError:
                    continue
                if result.output.strip():
                    outputs[command] = result.output
            return collect(outputs)

        def done(fields: list[Any]) -> None:
            self.fields = fields
            _fill_table(
                self.table,
                [[item.name, item.value or "-", item.status, item.source or "-"] for item in fields],
            )
            available = sum(1 for item in fields if item.status == "AVAILABLE")
            self.note.setText(
                f"{available} of {len(fields)} metrics were reported by the device. "
                "Unsupported commands on this firmware are expected and are not errors."
            )

        self.window.run_task(
            work, done, lambda message: QMessageBox.critical(self, "Diagnostics failed", message)
        )

    def export(self) -> None:
        if not self.fields:
            QMessageBox.information(self, "Nothing to export", "Collect diagnostics first.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export diagnostic report", "ont-diagnostics.md")
        if not path:
            return
        identity = self.window.identity
        report = render_report(
            "ONT Diagnostic Report",
            {
                "Device": identity.to_dict() if identity else {"state": "no identification performed"},
                "Diagnostics": [item.to_dict() for item in self.fields],
            },
        )
        try:
            Path(path).write_text(report, encoding="utf-8")
        except OSError as exc:
            QMessageBox.critical(self, "Export failed", str(exc))
            return
        self.note.setText(f"report written to {path}")


class LanDevicesPage(Page):
    """Daftar perangkat di jaringan lokal sendiri (IP/MAC/host/status)."""

    def __init__(self, window: "MainWindow") -> None:
        super().__init__(
            "Perangkat Terhubung",
            "Ping sweep subnet lokal + tabel ARP komputer ini. Hanya IP, "
            "MAC, nama host, dan status; cookie/sesi perangkat lain tidak diambil.",
        )
        self.window = window
        row = QHBoxLayout()
        self.host_edit = QLineEdit(str(window.settings.values["host"]))
        self.host_edit.setPlaceholderText("IP router, mis. 192.168.1.1")
        row.addWidget(self.host_edit, 1)
        scan_button = QPushButton("PINDAI PERANGKAT")
        scan_button.setObjectName("Primary")
        scan_button.clicked.connect(self.scan_now)
        row.addWidget(scan_button)
        self.body.addLayout(row)
        self.output = _wrap_text_edit(QPlainTextEdit())
        self.output.setReadOnly(True)
        self.output.setPlaceholderText(
            "Tekan PINDAI PERANGKAT sesudah terhubung ke WiFi/LAN router.")
        self.body.addWidget(self.output, 1)
        self.body.addLayout(_copy_paste_row(lambda: self.output.toPlainText()))

    def scan_now(self) -> None:
        host = self.host_edit.text().strip()
        self.output.setPlainText("Memindai subnet lokal, tunggu sebentar...")
        self.window.run_task(
            lambda: render_devices(scan_lan(host), host),
            self.output.setPlainText,
            lambda message: QMessageBox.critical(self, "Pindai gagal", message),
        )


class RecoveryPage(Page):
    """Guided, non-destructive access recovery."""

    def __init__(self, window: "MainWindow") -> None:
        super().__init__(
            "Access Recovery",
            "Guided diagnosis only. The workflow stops at identifying permissions and "
            "directing you to ISP or vendor procedures.",
        )
        self.window = window
        form = QFormLayout()
        self.host = QLineEdit(str(window.settings.values["host"]))
        self.web_port = QSpinBox()
        self.web_port.setRange(1, 65535)
        self.web_port.setValue(int(window.settings.values["web_port"]))
        self.telnet_port = QSpinBox()
        self.telnet_port.setRange(1, 65535)
        self.telnet_port.setValue(int(window.settings.values["port"]))
        form.addRow("ONT address", self.host)
        form.addRow("Web UI port", self.web_port)
        form.addRow("Telnet port", self.telnet_port)
        self.body.addLayout(form)

        self.run_button = QPushButton("Run recovery checks")
        self.run_button.setObjectName("Primary")
        self.run_button.clicked.connect(self.run_checks)
        self.export_button = QPushButton("Export report")
        self.export_button.clicked.connect(self.export)
        row = QHBoxLayout()
        row.addWidget(self.run_button)
        row.addWidget(self.export_button)
        row.addStretch(1)
        self.body.addLayout(row)

        self.table = _make_table(["#", "Step", "Status", "Evidence"])
        self.body.addWidget(self.table, 1)
        self.steps: list[Any] = []
        self.detail = _wrap_text_edit(QTextEdit())
        self.detail.setReadOnly(True)
        self.detail.setMaximumHeight(140)
        self.body.addWidget(self.detail)
        self.body.addLayout(_copy_paste_row(
            self.detail.toPlainText,
            lambda text: self.detail.setPlainText(text)))

    def run_checks(self) -> None:
        host = self.host.text().strip()
        web_port = self.web_port.value()
        telnet_port = self.telnet_port.value()

        def credential_probe() -> tuple[bool, str]:
            client = self.window.client
            if client is None or not client.session.authenticated:
                return False, "no authenticated session available"
            return True, f"authenticated, device reports {client.session.privilege}"

        def work() -> Any:
            return run_recovery(
                host,
                web_port=web_port,
                telnet_port=telnet_port,
                timeout=3.0,
                credential_probe=credential_probe,
            )

        self.run_button.setEnabled(False)

        def done(steps: list[Any]) -> None:
            self.steps = steps
            self.run_button.setEnabled(True)
            _fill_table(
                self.table,
                [[str(step.number), step.title, step.status, step.evidence] for step in steps],
            )
            self.detail.setPlainText("\n\n".join(f"{step.number}. {step.title}\n{step.detail}" for step in steps))

        def failed(message: str) -> None:
            self.run_button.setEnabled(True)
            QMessageBox.critical(self, "Recovery checks failed", message)

        self.window.run_task(work, done, failed)

    def export(self) -> None:
        if not self.steps:
            QMessageBox.information(self, "Nothing to export", "Run the recovery checks first.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export recovery report", "ont-recovery.md")
        if not path:
            return
        report = render_report(
            "ONT Access Recovery Report",
            {
                "Target": {"address": self.host.text().strip(), "web_port": self.web_port.value(),
                           "telnet_port": self.telnet_port.value()},
                "Steps": [step.to_dict() for step in self.steps],
            },
        )
        try:
            Path(path).write_text(report, encoding="utf-8")
        except OSError as exc:
            QMessageBox.critical(self, "Export failed", str(exc))
            return
        self.detail.setPlainText(f"report written to {path}")


class SettingsPage(Page):
    """Non-secret preferences and environment information."""

    def __init__(self, window: "MainWindow") -> None:
        super().__init__(
            "Application Settings",
            "Only non-secret preferences are stored. Credentials are never written to disk.",
        )
        self.window = window
        values = window.settings.values
        form = QFormLayout()
        self.host = QLineEdit(str(values["host"]))
        self.port = QSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(int(values["port"]))
        self.username = QLineEdit(str(values["username"]))
        self.timeout = QDoubleSpinBox()
        self.timeout.setRange(1.0, 120.0)
        self.timeout.setValue(float(values["timeout"]))
        self.retries = QSpinBox()
        self.retries.setRange(0, 5)
        self.retries.setValue(int(values["retries"]))
        self.auto_probe = QCheckBox("Probe management ports automatically in Access Recovery")
        self.auto_probe.setChecked(bool(values["auto_probe"]))
        form.addRow("Default host", self.host)
        form.addRow("Default port", self.port)
        form.addRow("Default username", self.username)
        form.addRow("Default timeout (s)", self.timeout)
        form.addRow("Default retries", self.retries)
        form.addRow("", self.auto_probe)
        self.body.addLayout(form)

        save = QPushButton("Save preferences")
        save.setObjectName("Primary")
        save.clicked.connect(self.save)
        self.body.addWidget(save, 0, Qt.AlignLeft)

        info = QLabel(
            f"Settings file: {window.settings.path}\n"
            f"Log directory: {app_data_dir() / 'logs'}\n"
            f"Backup root: {window.backups.root}"
        )
        info.setWordWrap(True)
        info.setObjectName("PageSubtitle")
        self.body.addWidget(info)

        upd_title = QLabel("Pembaruan Aplikasi")
        self.body.addWidget(upd_title)
        self.update_status = QLabel(f"Versi terinstall: v{__version__}")
        self.update_status.setWordWrap(True)
        self.body.addWidget(self.update_status)
        upd_row = QHBoxLayout()
        cek = QPushButton("CEK UPDATE")
        cek.clicked.connect(self._check_update)
        upd_row.addWidget(cek)
        self.update_download = QPushButton("DOWNLOAD EXE BARU")
        self.update_download.setVisible(False)
        self._update_url = ""
        self.update_download.clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl(self._update_url)))
        upd_row.addWidget(self.update_download)
        upd_row.addStretch(1)
        self.body.addLayout(upd_row)

        dm_title = QLabel("Device Manager (sesi login lokal)")
        self.body.addWidget(dm_title)
        self.dm_text = _wrap_text_edit(QTextEdit())
        self.dm_text.setReadOnly(True)
        self.dm_text.setMinimumHeight(140)
        self.body.addWidget(self.dm_text)
        dm_row = QHBoxLayout()
        for caption, handler in (
            ("Muat ulang sesi", self.refresh_device_manager),
            ("Logout perangkat ini", lambda: self.window._logout()),
            ("Cabut sesi terpilih (admin)", self._dm_revoke),
            ("Logout semua (admin)", self._dm_logout_all),
        ):
            button = QPushButton(caption)
            button.clicked.connect(handler)
            dm_row.addWidget(button)
        self.body.addLayout(dm_row)
        cfg = QFormLayout()
        self.dm_days = QSpinBox()
        self.dm_days.setRange(1, 3650)
        self.dm_days.setValue(window.accounts.session_days)
        self.dm_max = QSpinBox()
        self.dm_max.setRange(1, 1000)
        self.dm_max.setValue(window.accounts.max_devices)
        cfg.addRow("Masa berlaku sesi (hari)", self.dm_days)
        cfg.addRow("Batas perangkat per akun", self.dm_max)
        self.body.addLayout(cfg)
        dm_save = QPushButton("Simpan pengaturan sesi")
        dm_save.clicked.connect(self._dm_save_config)
        self.body.addWidget(dm_save, 0, Qt.AlignLeft)
        self.body.addStretch(1)

    def _check_update(self) -> None:
        self.update_status.setText("Memeriksa GitHub Release terbaru...")

        def done(info) -> None:
            if info.update_available:
                self._update_url = info.asset_url or info.release_url
                self.update_status.setText(
                    f"Versi baru tersedia: v{info.latest_version} "
                    f"(terinstall v{info.current_version}). "
                    f"Download: {self._update_url}")
                self.update_download.setVisible(True)
            else:
                self.update_status.setText(
                    f"Sudah versi terbaru: v{info.current_version}.")

        self.window.run_task(
            lambda: check_update(__version__, ".exe"), done,
            lambda message: self.update_status.setText(
                f"Cek update gagal: {message}"))

    def refresh_device_manager(self) -> None:
        import datetime

        def fmt(ts: int) -> str:
            return datetime.datetime.fromtimestamp(ts).strftime(
                "%Y-%m-%d %H:%M")

        accounts = self.window.accounts
        lines = []
        self._dm_ids = []
        for info in accounts.list_sessions():
            self._dm_ids.append(info.session_id)
            status = "AKTIF" if info.active else (
                "DICABUT" if info.revoked else "KEDALUWARSA")
            marker = " (perangkat ini)" if (
                info.session_id == self.window.current_session_id) else ""
            lines.append(
                f"[{len(self._dm_ids)}] {info.username} - "
                f"{info.device_name} ({info.device_model}){marker}\n"
                f"    status {status}, login terakhir "
                f"{fmt(info.last_login_at)}, kedaluwarsa "
                f"{fmt(info.expires_at)}")
        if not lines:
            lines.append("Belum ada sesi login.")
        user = self.window.current_user
        if user and is_dev_username(user):
            lines.append("\nAkun lokal: " + ", ".join(accounts.list_users()))
            lines.append("Riwayat login terakhir:")
            for name, event, dev, at in accounts.login_history(20):
                lines.append(f"  {fmt(at)} {name} {event} di {dev}")
        self.dm_text.setPlainText("\n".join(lines))

    def _dm_admin_only(self) -> bool:
        user = self.window.current_user
        if user and is_dev_username(user):
            return True
        QMessageBox.information(self, "Device Manager", "Hanya admin dev.")
        return False

    def _dm_revoke(self) -> None:
        if not self._dm_admin_only():
            return
        number, ok = _prompt_text(
            self, "Cabut sesi", "Nomor sesi pada daftar:")
        ids = getattr(self, "_dm_ids", [])
        if ok and number.strip().isdigit():
            index = int(number.strip())
            if 1 <= index <= len(ids):
                self.window.accounts.revoke_session(ids[index - 1])
                self.refresh_device_manager()

    def _dm_logout_all(self) -> None:
        if not self._dm_admin_only():
            return
        count = self.window.accounts.logout_all()
        QMessageBox.information(
            self, "Device Manager", f"{count} sesi dicabut.")
        self.refresh_device_manager()

    def _dm_save_config(self) -> None:
        self.window.accounts.set_setting("session_days", self.dm_days.value())
        self.window.accounts.set_setting("max_devices", self.dm_max.value())
        QMessageBox.information(
            self, "Device Manager", "Pengaturan sesi disimpan.")

    def save(self) -> None:
        try:
            host = self.host.text().strip()
            config = TelnetConfig(host=host, port=self.port.value(), timeout=self.timeout.value())
        except ValidationError as exc:
            QMessageBox.warning(self, "Invalid input", str(exc))
            return
        self.window.settings.values.update(
            {
                "host": config.host,
                "port": config.port,
                "username": self.username.text().strip()[:128],
                "timeout": config.timeout,
                "retries": self.retries.value(),
                "auto_probe": self.auto_probe.isChecked(),
            }
        )
        try:
            self.window.settings.save()
        except OSError as exc:
            QMessageBox.critical(self, "Save failed", str(exc))
            return
        QMessageBox.information(self, "Saved", "Preferences saved. No credential was stored.")


class AboutPage(Page):
    """Application identity and safety constraints."""

    def __init__(self, window: "MainWindow") -> None:
        super().__init__("About", "")
        self.window = window
        text = _wrap_text_edit(QTextEdit())
        text.setReadOnly(True)
        text.setHtml(
            f"""
            <h2 style="color:{PALETTE['accent_cyan']}">{APP_NAME}</h2>
            <p>Version {__version__} &middot; published by {APP_PUBLISHER}</p>
            <p>Authorised inspection, diagnostics and backup toolkit for Huawei
            optical network terminals (HG8145, HG8245, EG8145 and compatible models).</p>
            <h3>Safety constraints</h3>
            <ul>
              <li>No credential bypass, digest replacement or privilege escalation.</li>
              <li>Credentials are held in memory only and cleared after use.</li>
              <li>Configuration values are shown exactly as stored in your file; logs never write credentials.</li>
              <li>Vendor-encrypted or compressed configuration containers are reported, not cracked.</li>
              <li>Restore stages a verified copy; the device and existing files are never overwritten.</li>
            </ul>
            <h3>Reporting results honestly</h3>
            <p>Test status vocabulary: PASSED, FAILED, NOT TESTED, PENDING. Unobserved device
            fields are shown as NOT AVAILABLE rather than guessed.</p>
            <p>{DEV_CONTACT}</p>
            """
        )
        self.body.addWidget(text, 1)
        self.body.addLayout(_copy_paste_row(
            text.toPlainText, lambda value: text.setPlainText(value)))
        wa = QPushButton("Chat WhatsApp Dev")
        wa.clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl(DEV_WHATSAPP_URL)))
        self.body.addWidget(wa, 0, Qt.AlignLeft)
        self.about_update_status = QLabel(f"Versi terinstall: v{__version__}")
        self.about_update_status.setWordWrap(True)
        self.body.addWidget(self.about_update_status)
        cek = QPushButton("CEK UPDATE")
        cek.clicked.connect(self._check_update)
        self.body.addWidget(cek, 0, Qt.AlignLeft)

    def _check_update(self) -> None:
        self.about_update_status.setText(
            "Memeriksa GitHub Release terbaru...")

        def done(info) -> None:
            if info.update_available:
                url = info.asset_url or info.release_url
                self.about_update_status.setText(
                    f"Versi baru tersedia: v{info.latest_version} "
                    f"(terinstall v{info.current_version}). Download: {url}")
                QDesktopServices.openUrl(QUrl(url))
            else:
                self.about_update_status.setText(
                    f"Sudah versi terbaru: v{info.current_version}.")

        self.window.run_task(
            lambda: check_update(__version__, ".exe"), done,
            lambda message: self.about_update_status.setText(
                f"Cek update gagal: {message}"))


def _prompt_text(parent: QWidget, title: str, label: str) -> tuple[str, bool]:
    """Small modal prompt returning (text, accepted)."""
    from PySide6.QtWidgets import QInputDialog

    return QInputDialog.getText(parent, title, label)


# --------------------------------------------------------------------------- window

class LoginDialog(QDialog):
    """Login / register gate shown before the main menu.

    Accounts are local to this device (see app.accounts).  The password
    field is masked and cleared on every attempt.
    """

    def __init__(self, accounts: AccountStore, parent: Any = None) -> None:
        super().__init__(parent)
        self.accounts = accounts
        self.current_user: str | None = None
        self.current_session_id: str | None = None
        self._mode = "login"
        self.setWindowTitle(f"{APP_NAME} {__version__} - Login")
        self.setMinimumWidth(420)

        layout = QVBoxLayout(self)
        brand = QLabel("Universal ONT Inspector Pro")
        brand.setObjectName("BrandTitle")
        brand.setWordWrap(True)
        layout.addWidget(brand)
        sub = QLabel(f"v{__version__} \u00b7 {APP_PUBLISHER}")
        sub.setObjectName("BrandSubtitle")
        layout.addWidget(sub)
        self.title_label = QLabel("Login")
        layout.addWidget(self.title_label)
        hint = QLabel("Akun tersimpan lokal di perangkat ini.")
        hint.setWordWrap(True)
        layout.addWidget(hint)

        form = QFormLayout()
        self.username_edit = QLineEdit()
        self.password_edit = QLineEdit()
        self.password_edit.setEchoMode(QLineEdit.Password)
        self.confirm_edit = QLineEdit()
        self.confirm_edit.setEchoMode(QLineEdit.Password)
        form.addRow("Username", self.username_edit)
        form.addRow("Sandi", self.password_edit)
        self.confirm_label = QLabel("Ulangi sandi")
        form.addRow(self.confirm_label, self.confirm_edit)
        layout.addLayout(form)
        self.confirm_label.hide()
        self.confirm_edit.hide()

        self.remember_check = QCheckBox("Ingat Perangkat Ini")
        self.remember_check.setChecked(True)
        layout.addWidget(self.remember_check)
        self.error_label = QLabel("")
        self.error_label.setWordWrap(True)
        self.error_label.setStyleSheet(f"color: {PALETTE['error']};")
        layout.addWidget(self.error_label)

        self.submit_button = QPushButton("LOGIN")
        self.submit_button.clicked.connect(self._submit)
        layout.addWidget(self.submit_button)
        self.toggle_button = QPushButton("Belum punya akun? DAFTAR")
        self.toggle_button.clicked.connect(self._toggle_mode)
        layout.addWidget(self.toggle_button)
        contact = QLabel(DEV_CONTACT)
        contact.setWordWrap(True)
        layout.addWidget(contact)
        wa = QPushButton("Chat WhatsApp Dev")
        wa.clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl(DEV_WHATSAPP_URL)))
        layout.addWidget(wa)
        self.password_edit.returnPressed.connect(self._submit)
        self.confirm_edit.returnPressed.connect(self._submit)
        self.username_edit.setFocus()
        _make_labels_selectable(self)

    def _toggle_mode(self) -> None:
        self._mode = "register" if self._mode == "login" else "login"
        registering = self._mode == "register"
        self.title_label.setText("Daftar Akun" if registering else "Login")
        self.submit_button.setText("DAFTAR" if registering else "LOGIN")
        self.toggle_button.setText(
            "Sudah punya akun? LOGIN" if registering
            else "Belum punya akun? DAFTAR"
        )
        self.confirm_label.setVisible(registering)
        self.confirm_edit.setVisible(registering)
        self.error_label.setText("")
        self.password_edit.clear()
        self.confirm_edit.clear()

    def _submit(self) -> None:
        username = self.username_edit.text()
        password = self.password_edit.text()
        confirm = self.confirm_edit.text()
        self.password_edit.clear()
        self.confirm_edit.clear()
        if self._mode == "register" and password != confirm:
            self.error_label.setText("Sandi dan ulangi sandi tidak sama.")
            return
        try:
            if self._mode == "register":
                self.accounts.register(username, password)
            user = self.accounts.authenticate(username, password)
        except AccountError as exc:
            self.error_label.setText(str(exc))
            return
        if user is None:
            self.error_label.setText("Username atau sandi salah.")
            return
        self.current_session_id, _token = self.accounts.create_session(
            user, remember=self.remember_check.isChecked())
        self.current_user = user
        self.accept()


def prompt_login(window: "MainWindow") -> bool:
    """Show the login gate; True when signed in (window user is set).

    A valid remembered session signs in automatically (token rotated).
    """
    remembered = window.accounts.auto_login()
    if remembered is not None:
        user, session_id = remembered
        window.current_session_id = session_id
        window.set_current_user(user)
        return True
    dialog = LoginDialog(window.accounts, window)
    if dialog.exec() != QDialog.Accepted or dialog.current_user is None:
        return False
    window.current_session_id = dialog.current_session_id
    window.set_current_user(dialog.current_user)
    return True


class MainWindow(QMainWindow):
    """Application shell: navigation, shared state and task orchestration."""

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"{APP_NAME} {__version__}")
        self.resize(1280, 820)
        self.setMinimumSize(1080, 700)

        icon_path = Path(__file__).resolve().parent.parent / "assets" / "icon.ico"
        if icon_path.is_file():
            self.setWindowIcon(QIcon(str(icon_path)))

        self.settings = Settings()
        self.router_type = "Huawei"
        self._syncing_router_type = False
        self.accounts = AccountStore()
        self.current_user: str | None = None
        self.current_session_id: str | None = None
        self.backups = BackupManager()
        self.client: TelnetClient | None = None
        self.identity: Any = None
        self.config_report: Any = None
        self.last_outputs: dict[str, str] = {}
        self._tasks: list[Task] = []

        root = QWidget()
        layout = QHBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(226)
        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(0, 0, 0, 0)
        sidebar_layout.setSpacing(0)
        brand = QLabel(APP_NAME)
        brand.setObjectName("BrandTitle")
        brand.setWordWrap(True)
        brand_sub = QLabel(f"v{__version__} · authorized use")
        brand_sub.setObjectName("BrandSubtitle")
        sidebar_layout.addWidget(brand)
        sidebar_layout.addWidget(brand_sub)

        self.nav = QListWidget()
        self.nav.setObjectName("Nav")
        self.nav.addItems(list(NAV_ENTRIES))
        self.nav.currentRowChanged.connect(self._on_nav)
        sidebar_layout.addWidget(self.nav, 1)

        self.connection_chip = QLabel("DISCONNECTED")
        self.connection_chip.setObjectName("StatusChip")
        self.connection_chip.setStyleSheet(chip_style("idle"))
        self.connection_chip.setAlignment(Qt.AlignCenter)
        chip_wrap = QVBoxLayout()
        chip_wrap.setContentsMargins(12, 8, 12, 14)
        self.user_label = QLabel("")
        self.user_label.setWordWrap(True)
        chip_wrap.addWidget(self.user_label)
        self.logout_button = QPushButton("LOGOUT")
        self.logout_button.clicked.connect(self._logout)
        chip_wrap.addWidget(self.logout_button)
        chip_wrap.addWidget(self.connection_chip)
        sidebar_layout.addLayout(chip_wrap)

        layout.addWidget(sidebar)

        self.stack = QStackedWidget()
        self.dashboard = DashboardPage(self)
        self.telnet_page = TelnetPage(self)
        self.device_page = DevicePage(self)
        self.config_page = ConfigPage(self)
        self.hash_page = HashPage(self)
        self.backup_page = BackupPage(self)
        self.diagnostics_page = DiagnosticsPage(self)
        self.lan_page = LanDevicesPage(self)
        self.recovery_page = RecoveryPage(self)
        self.settings_page = SettingsPage(self)
        self.about_page = AboutPage(self)
        for page in (
            self.dashboard,
            self.telnet_page,
            self.device_page,
            self.config_page,
            self.hash_page,
            self.backup_page,
            self.diagnostics_page,
            self.lan_page,
            self.recovery_page,
            self.settings_page,
            self.about_page,
        ):
            self.stack.addWidget(page)
        layout.addWidget(self.stack, 1)

        splitter_host = QSplitter(Qt.Horizontal)
        splitter_host.addWidget(root)
        self.setCentralWidget(root)

        self.statusBar().showMessage(f"{APP_NAME} {__version__} — ready")
        self.nav.setCurrentRow(0)
        _make_labels_selectable(self)

    def set_router_type(self, router_type: str) -> None:
        """Shared Dashboard/Telnet catalog/config-reader router type."""
        if router_type not in BRANDS or self._syncing_router_type:
            return
        self.router_type = router_type
        self._syncing_router_type = True
        try:
            dashboard = getattr(self, "dashboard", None)
            if dashboard is not None:
                dashboard.router_type_combo.setCurrentText(router_type)
            telnet = getattr(self, "telnet_page", None)
            if telnet is not None:
                if telnet.brand_combo.currentText() != router_type:
                    telnet.brand_combo.setCurrentText(router_type)
                telnet._rebuild_catalog()
            config = getattr(self, "config_page", None)
            if config is not None:
                config.brand.setCurrentIndex(
                    {"Huawei": 1, "ZTE": 2, "FiberHome": 3}.get(router_type, 0))
        finally:
            self._syncing_router_type = False

    # ------------------------------------------------------------- app login
    def set_current_user(self, user: str | None) -> None:
        self.current_user = user
        self.user_label.setText(f"Masuk sebagai: {user}" if user else "")

    def _logout(self) -> None:
        self.detach_client()
        self.accounts.logout_session(self.current_session_id,
                                     self.current_user or "")
        self.current_session_id = None
        self.set_current_user(None)
        self.hide()
        if prompt_login(self):
            self.nav.setCurrentRow(0)
            self.show()
        else:
            self.close()

    # ------------------------------------------------------------- navigation
    def _on_nav(self, index: int) -> None:
        if 0 <= index < self.stack.count():
            self.stack.setCurrentIndex(index)
            if index == 9:
                self.settings_page.refresh_device_manager()
            self.statusBar().showMessage(f"{NAV_ENTRIES[index]}  -  {APP_NAME} {__version__}")

    # ------------------------------------------------------------- task glue
    def run_task(
        self,
        function: Callable[[], Any],
        on_success: Callable[[Any], None],
        on_error: Callable[[str], None],
    ) -> Task:
        """Run `function` in a worker thread and route the outcome on the GUI thread."""
        task = Task(function)
        self._tasks.append(task)

        def finish() -> None:
            if task in self._tasks:
                self._tasks.remove(task)

        task.succeeded.connect(on_success)
        task.succeeded.connect(lambda _result: finish())
        task.failed.connect(on_error)
        task.failed.connect(lambda _message: finish())
        task.finished.connect(task.deleteLater)
        task.start()
        return task

    # ------------------------------------------------------------ shared state
    def attach_client(self, client: TelnetClient) -> None:
        self.detach_client()
        self.client = client
        self._update_connection_chip()

    def detach_client(self) -> None:
        if self.client is not None:
            try:
                self.client.close()
            except TelnetError as exc:
                _log.warning("close failed: %s", exc)
            self.client = None
        self._update_connection_chip()

    def _update_connection_chip(self) -> None:
        session = self.client.session if self.client else None
        if session and session.connected and session.authenticated:
            self.connection_chip.setText(f"CONNECTED · {session.host}")
            self.connection_chip.setStyleSheet(chip_style("ok"))
        elif session and session.connected:
            self.connection_chip.setText(f"OPEN · {session.host}")
            self.connection_chip.setStyleSheet(chip_style("warn"))
        else:
            self.connection_chip.setText("DISCONNECTED")
            self.connection_chip.setStyleSheet(chip_style("idle"))

    def refresh_views(self) -> None:
        self._update_connection_chip()
        self.dashboard.refresh()
        self.device_page.refresh()
        self.backup_page.refresh()

    # ---------------------------------------------------------------- lifecycle
    def closeEvent(self, event: Any) -> None:  # noqa: N802 - Qt override
        for task in list(self._tasks):
            task.wait(1500)
        self.detach_client()
        super().closeEvent(event)


def create_application(argv: list[str] | None = None) -> tuple[QApplication, MainWindow]:
    """Create the Qt application and main window (import-safe, no I/O)."""
    app = QApplication.instance() or QApplication(argv or [])
    app.setStyleSheet(STYLESHEET)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(__version__)
    window = MainWindow()
    return app, window


__all__ = ["MainWindow", "create_application", "NAV_ENTRIES", "Task",
           "Settings", "LoginDialog", "prompt_login"]
