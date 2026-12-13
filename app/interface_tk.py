"""Tkinter edition of Universal ONT Inspector Pro (Winlator-friendly).

PySide6/Qt6 fails to load under Winlator (``DLL load failed while importing
QtCore``), so this module provides the same eleven pages using only the Python
standard library GUI toolkit.  It reuses the existing core modules unchanged:

    telnet_manager, device_detector, config_analyzer, hash_analyzer,
    backup_manager, diagnostics, security

Security posture (identical to the Qt edition):
  * Credentials are entered manually by the operator, used once for the
    login attempt, then wiped from the entry field.  They are never stored
    on disk, never written to logs, and never shown in reports.
  * Full manual terminal: after login with the operator's own credentials,
    any line typed is sent exactly as typed (like Termux). The automatic
    identification scan remains read-only.
  * No credential bypass, no hash replacement, no privilege escalation.
"""

from __future__ import annotations

import json
import os
import queue
import re
import threading
import time
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable

from . import APP_NAME, APP_PUBLISHER, APP_SLUG, DEV_CONTACT, DEV_WHATSAPP_URL, __version__
from .accounts import AccountError, AccountStore, is_dev_username
from .backup_manager import BackupError, BackupManager
from .command_catalog import BRANDS, CatalogCommand, commands_for, save_command
from .config_analyzer import analyze_config, describe_backup_requirement
from .config_reader import read_config
from .device_detector import identify_command_results, read_only_commands
from .diagnostics import collect as collect_diagnostics
from .diagnostics import render_report, run_recovery
from .lan_devices import render_devices, scan_lan
from .hash_analyzer import HashAnalyzer, compare_hashes, sha256_file
from .security import ValidationError, redact, sanitize_console_text, validate_command
from .telnet_manager import (
    DEFAULT_HOST,
    CommandResult,
    TelnetClient,
    TelnetConfig,
    TelnetError,
    probe_tcp,
)
from .theme import PALETTE
from .updater import check_update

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

# --------------------------------------------------------------------------- #
# Read-only command guard
# --------------------------------------------------------------------------- #
# The core validate_command() only blocks injection characters; read-only
# policy is the caller's job.  Only these leading verbs / exact commands may
# be sent to the device from this interface.
_READ_ONLY_PREFIXES = (
    "display ",
    "show ",
    "get ",
    "cat /proc/",
    "cat /etc/",
    "ping ",
    "help",
)
_READ_ONLY_EXACT = {"ifconfig", "display", "show", "help", "?"}
_FORBIDDEN_RE = re.compile(
    r"(?i)\b(set|reboot|reset|su|sudo|rm|mv|cp|chmod|chown|kill|write|save|"
    r"erase|format|upgrade|load|tftp|ftp|wget|curl|passwd|add|delete|del|"
    r"undo|commit|apply|enable|configure|config|shell|sh|bash)\b"
)


def is_read_only_command(command: str) -> bool:
    """Return True only for commands this interface may send to a device."""
    try:
        candidate = validate_command(command)
    except ValidationError:
        return False
    lowered = candidate.lower()
    if _FORBIDDEN_RE.search(lowered):
        return False
    if lowered in _READ_ONLY_EXACT:
        return True
    return lowered.startswith(_READ_ONLY_PREFIXES)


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


# --------------------------------------------------------------------------- #
# Settings (non-secret preferences only; credentials are never persisted)
# --------------------------------------------------------------------------- #
def _settings_path() -> Path:
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
    root = Path(base) if base else Path.home() / ".local" / "share"
    return root / APP_SLUG / "settings-tk.json"


class TkSettings:
    """Small JSON preference store.  Holds no credentials, ever."""

    DEFAULTS: dict[str, Any] = {
        "host": DEFAULT_HOST,
        "port": 23,
        "timeout": 8.0,
        "web_port": 80,
        "operator": "local-operator",
    }

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or _settings_path()
        self.values: dict[str, Any] = dict(self.DEFAULTS)
        self.load()

    def load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if isinstance(data, dict):
            for key in self.DEFAULTS:
                if key in data:
                    self.values[key] = data[key]

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps(self.values, indent=2, sort_keys=True), encoding="utf-8"
        )


# --------------------------------------------------------------------------- #
# Small widget helpers
# --------------------------------------------------------------------------- #
def _label(parent: tk.Misc, text: str, *, dim: bool = False, bold: bool = False,
           size: int = 10) -> tk.Label:
    return tk.Label(
        parent,
        text=text,
        bg=PALETTE["bg"],
        fg=PALETTE["text_dim"] if dim else PALETTE["text"],
        font=("Segoe UI", size, "bold" if bold else "normal"),
        anchor="w",
        justify="left",
    )


def _entry(parent: tk.Misc, var: tk.StringVar, *, show: str = "", width: int = 28) -> tk.Entry:
    return tk.Entry(
        parent,
        textvariable=var,
        show=show,
        width=width,
        bg=PALETTE["panel_alt"],
        fg=PALETTE["text"],
        insertbackground=PALETTE["accent_cyan"],
        relief="flat",
        highlightthickness=1,
        highlightbackground=PALETTE["border"],
        highlightcolor=PALETTE["accent"],
        font=("Segoe UI", 10),
    )


def _button(parent: tk.Misc, text: str, command: Callable[[], None],
            *, accent: bool = False, danger: bool = False) -> tk.Button:
    bg = PALETTE["accent"] if accent else PALETTE["panel_alt"]
    fg = "#ffffff" if accent else (PALETTE["error"] if danger else PALETTE["text"])
    return tk.Button(
        parent,
        text=text,
        command=command,
        bg=bg,
        fg=fg,
        activebackground=PALETTE["accent"] if accent else PALETTE["panel"],
        activeforeground="#ffffff",
        relief="flat",
        padx=12,
        pady=5,
        font=("Segoe UI", 10, "bold" if accent else "normal"),
        cursor="hand2",
    )


def _clipboard_copy(widget: tk.Misc, text: str) -> None:
    widget.clipboard_clear()
    widget.clipboard_append(text)
    widget.update()


def _text_box(parent: tk.Misc, height: int = 14) -> tk.Text:
    frame = tk.Frame(parent, bg=PALETTE["bg"])
    frame.pack(fill="both", expand=True, padx=12, pady=6)
    tools = tk.Frame(frame, bg=PALETTE["bg"])
    tools.pack(fill="x", pady=(0, 4))
    box = tk.Text(
        frame,
        height=height,
        bg="#070d17",
        fg="#cfe3ff",
        insertbackground=PALETTE["accent_cyan"],
        relief="flat",
        highlightthickness=1,
        highlightbackground=PALETTE["border"],
        font=("Consolas", 10),
        wrap="char",  # break long unspaced tokens too
    )
    scroll = tk.Scrollbar(frame, command=box.yview)
    hscroll = tk.Scrollbar(frame, orient="horizontal", command=box.xview)
    box.configure(yscrollcommand=scroll.set, xscrollcommand=hscroll.set)
    hscroll.pack(side="bottom", fill="x")
    box.pack(side="left", fill="both", expand=True)
    scroll.pack(side="right", fill="y")

    def _copy_all() -> None:
        _clipboard_copy(box, box.get("1.0", "end-1c"))

    def _paste() -> None:
        try:
            text = box.clipboard_get()
        except tk.TclError:
            return
        was_disabled = str(box.cget("state")) == "disabled"
        box.configure(state="normal")
        box.insert("insert", text)
        if was_disabled:
            box.configure(state="disabled")

    _button(tools, "SALIN", _copy_all).pack(side="left", padx=(0, 6))
    _button(tools, "TEMPEL", _paste).pack(side="left")
    return box


def _set_text(box: tk.Text, text: str, *, show_all: bool = False) -> None:
    box.configure(state="normal")
    box.delete("1.0", "end")
    cleaned = sanitize_console_text(text, 2_000_000)
    box.insert("1.0", cleaned if show_all else redact(cleaned))
    box.configure(state="disabled")


def _append_text(box: tk.Text, text: str) -> None:
    box.configure(state="normal")
    box.insert("end", redact(sanitize_console_text(text, 200_000)))
    box.see("end")
    box.configure(state="disabled")


def _last_output_block(text: str) -> str:
    """Blok terakhir output terminal: mulai dari perintah '> ...' terakhir."""
    marker = text.rfind("\n> ")
    block = text[marker + 1:] if marker >= 0 else text
    return block.strip()


class Page(tk.Frame):
    def __init__(self, parent: tk.Misc, title: str, subtitle: str = "") -> None:
        super().__init__(parent, bg=PALETTE["bg"])
        _label(self, title, bold=True, size=16).pack(anchor="w", padx=12, pady=(12, 0))
        if subtitle:
            _label(self, subtitle, dim=True).pack(anchor="w", padx=12, pady=(0, 8))


# --------------------------------------------------------------------------- #
# Main window
# --------------------------------------------------------------------------- #
class MainWindowTk(tk.Tk):
    """Tkinter main window with the same eleven pages as the Qt edition."""

    def __init__(self) -> None:
        super().__init__()
        self.title(f"{APP_NAME} {__version__} (Tkinter)")
        self.geometry("1180x760")
        self.minsize(940, 600)
        self.configure(bg=PALETTE["bg"])

        self.settings = TkSettings()
        self.client: TelnetClient | None = None
        self.identity: Any = None
        self.command_results: list[CommandResult] = []
        self.config_payload: bytes = b""
        self.config_name: str = "hw_ctree.xml"
        self.hash_analyzer = HashAnalyzer()
        self.backups = BackupManager()
        self._jobs: queue.Queue[tuple[Callable[[Any], None], Any]] = queue.Queue()
        self._busy = False

        self.accounts = AccountStore()
        self.current_user: str | None = None
        self.current_session_id: str | None = None
        # Shared Dashboard/Telnet/Config state: IP/host + router type.
        self.var_host = tk.StringVar(value=str(self.settings.values["host"]))
        self.var_router_type = tk.StringVar(value="Huawei")
        self.var_router_type.trace_add(
            "write", lambda *_a: self._on_router_type_changed())
        self._login_frame: tk.Frame | None = None
        self._build_layout()
        self._install_copy_paste_menus()
        remembered = self.accounts.auto_login()
        if remembered is not None:
            self.current_user, self.current_session_id = remembered
            self.user_label.configure(
                text=f"Masuk sebagai: {self.current_user}")
        else:
            self._show_login()
        self._poll_jobs()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._log_dashboard("Application started (Tkinter edition).")
        self._log_dashboard(
            "No device connected. Open Telnet Manager to connect with your "
            "own authorized credentials."
        )

    # ------------------------------------------------------------- layout
    def _build_layout(self) -> None:
        sidebar = tk.Frame(self, bg=PALETTE["bg_alt"], width=230)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        tk.Label(sidebar, text="Huawei ONT", bg=PALETTE["bg_alt"],
                 fg=PALETTE["text"], font=("Segoe UI", 15, "bold"),
                 anchor="w").pack(fill="x", padx=16, pady=(16, 0))
        tk.Label(sidebar, text="Inspector Pro", bg=PALETTE["bg_alt"],
                 fg=PALETTE["accent_cyan"], font=("Segoe UI", 15, "bold"),
                 anchor="w").pack(fill="x", padx=16)
        tk.Label(sidebar, text=f"v{__version__}  -  {APP_PUBLISHER}",
                 bg=PALETTE["bg_alt"], fg=PALETTE["text_dim"],
                 font=("Segoe UI", 9), anchor="w").pack(fill="x", padx=16, pady=(2, 12))

        self.nav_buttons: list[tk.Button] = []
        for index, name in enumerate(NAV_ENTRIES):
            btn = tk.Button(
                sidebar, text=name, anchor="w",
                command=lambda i=index: self.show_page(i),
                bg=PALETTE["bg_alt"], fg=PALETTE["text_dim"],
                activebackground=PALETTE["panel"], activeforeground=PALETTE["text"],
                relief="flat", padx=16, pady=7, font=("Segoe UI", 10), cursor="hand2",
            )
            btn.pack(fill="x", padx=6, pady=1)
            self.nav_buttons.append(btn)

        self.status_chip = tk.Label(
            sidebar, text="DISCONNECTED", bg=PALETTE["panel"],
            fg=PALETTE["text_dim"], font=("Segoe UI", 9, "bold"), pady=6,
        )
        self.status_chip.pack(side="bottom", fill="x", padx=12, pady=12)
        self.logout_button = tk.Button(
            sidebar, text="LOGOUT", command=self._logout,
            bg=PALETTE["panel"], fg=PALETTE["accent_cyan"],
            activebackground=PALETTE["panel_alt"],
            activeforeground=PALETTE["text"],
            relief="flat", pady=6, font=("Segoe UI", 9, "bold"), cursor="hand2",
        )
        self.logout_button.pack(side="bottom", fill="x", padx=12, pady=(0, 6))
        self.user_label = tk.Label(
            sidebar, text="", bg=PALETTE["bg_alt"], fg=PALETTE["text_dim"],
            font=("Segoe UI", 9), anchor="w", wraplength=200, justify="left",
        )
        self.user_label.pack(side="bottom", fill="x", padx=12, pady=(0, 6))

        content = tk.Frame(self, bg=PALETTE["bg"])
        content.pack(side="left", fill="both", expand=True)

        self.pages: list[Page] = [
            self._page_dashboard(content),
            self._page_telnet(content),
            self._page_device(content),
            self._page_config(content),
            self._page_hash(content),
            self._page_backup(content),
            self._page_diagnostics(content),
            self._page_lan_devices(content),
            self._page_recovery(content),
            self._page_settings(content),
            self._page_about(content),
        ]
        self.status_bar = tk.Label(
            content, text="", bg=PALETTE["bg_alt"], fg=PALETTE["text_dim"],
            font=("Segoe UI", 9), anchor="w", padx=12, pady=4,
        )
        self.status_bar.pack(side="bottom", fill="x")
        self.show_page(0)

    def show_page(self, index: int) -> None:
        for i, page in enumerate(self.pages):
            if i == index:
                page.pack(fill="both", expand=True)
            else:
                page.pack_forget()
            btn = self.nav_buttons[i]
            if i == index:
                btn.configure(bg=PALETTE["accent"], fg="#ffffff",
                              font=("Segoe UI", 10, "bold"))
            else:
                btn.configure(bg=PALETTE["bg_alt"], fg=PALETTE["text_dim"],
                              font=("Segoe UI", 10))
        self.status_bar.configure(
            text=f"{NAV_ENTRIES[index]}  -  {APP_NAME} {__version__}"
        )
        if index == 0:
            self._refresh_dashboard()
        elif index == 2:
            self._refresh_device()
        elif index == 5:
            self._refresh_backups()
        elif index == 9:
            self._refresh_device_manager()

    # ---------------------------------------------------------- threading
    def run_async(self, work: Callable[[], Any],
                  done: Callable[[Any], None],
                  failed: Callable[[str], None] | None = None) -> None:
        """Run *work* on a thread; deliver the result on the Tk thread."""
        if self._busy:
            messagebox.showinfo(APP_NAME, "Another operation is still running.")
            return
        self._busy = True

        def runner() -> None:
            try:
                result = work()
            except Exception as exc:  # noqa: BLE001 - surfaced to operator
                message = redact(str(exc))
                self._jobs.put((lambda _r, m=message: self._finish(failed, m), None))
            else:
                self._jobs.put((lambda r: self._finish(done, r), result))

        threading.Thread(target=runner, daemon=True).start()

    def _finish(self, callback: Callable[[Any], None] | None, payload: Any) -> None:
        self._busy = False
        if callback is not None:
            callback(payload)
        elif isinstance(payload, str):
            messagebox.showerror(APP_NAME, payload)

    def _poll_jobs(self) -> None:
        try:
            while True:
                callback, payload = self._jobs.get_nowait()
                callback(payload)
        except queue.Empty:
            pass
        self.after(80, self._poll_jobs)


    def _on_router_type_changed(self) -> None:
        if getattr(self, "catalog_inner", None) is not None:
            self._rebuild_catalog()

    # ---------------------------------------------------------- app login
    def _install_copy_paste_menus(self) -> None:
        """Right-click Salin/Tempel/Pilih Semua on every text widget/label."""
        def show_menu(event: tk.Event) -> None:
            widget = event.widget
            menu = tk.Menu(self, tearoff=0)

            def do_copy() -> None:
                try:
                    text = widget.get("sel.first", "sel.last")
                except Exception:
                    try:
                        text = widget.get()
                    except Exception:
                        text = str(widget.cget("text"))
                _clipboard_copy(self, text)

            def do_paste() -> None:
                try:
                    text = self.clipboard_get()
                except tk.TclError:
                    return
                was_disabled = False
                try:
                    was_disabled = str(widget.cget("state")) == "disabled"
                    if was_disabled:
                        widget.configure(state="normal")
                    widget.insert("insert", text)
                except Exception:
                    pass
                finally:
                    if was_disabled:
                        widget.configure(state="disabled")

            def do_select_all() -> None:
                try:
                    widget.select_range(0, "end")
                except Exception:
                    try:
                        widget.tag_add("sel", "1.0", "end")
                    except Exception:
                        pass

            menu.add_command(label="Salin", command=do_copy)
            if not isinstance(widget, tk.Label):
                menu.add_command(label="Tempel", command=do_paste)
                menu.add_command(label="Pilih Semua", command=do_select_all)
            menu.tk_popup(event.x_root, event.y_root)

        for cls in ("Entry", "Text", "Label"):
            self.bind_class(cls, "<Button-3>", show_menu, add="+")

    def _show_login(self) -> None:
        """Full-window login / register gate shown before the main menu."""
        if self._login_frame is not None:
            self._login_frame.destroy()
        frame = tk.Frame(self, bg=PALETTE["bg"])
        frame.place(relx=0, rely=0, relwidth=1, relheight=1)
        frame.tkraise()
        self._login_frame = frame
        self._login_mode = "login"

        card = tk.Frame(frame, bg=PALETTE["panel"], highlightthickness=1,
                        highlightbackground=PALETTE["border"], padx=28, pady=24)
        card.place(relx=0.5, rely=0.5, anchor="center", width=420)
        tk.Label(card, text="Universal ONT", bg=PALETTE["panel"],
                 fg=PALETTE["text"], font=("Segoe UI", 18, "bold"),
                 anchor="w").pack(fill="x")
        tk.Label(card, text="Inspector Pro", bg=PALETTE["panel"],
                 fg=PALETTE["accent_cyan"], font=("Segoe UI", 18, "bold"),
                 anchor="w").pack(fill="x")
        tk.Label(card, text=f"v{__version__}  -  {APP_PUBLISHER}",
                 bg=PALETTE["panel"], fg=PALETTE["text_dim"],
                 font=("Segoe UI", 9), anchor="w").pack(fill="x", pady=(2, 14))
        self._login_title = tk.Label(
            card, text="Login", bg=PALETTE["panel"], fg=PALETTE["text"],
            font=("Segoe UI", 14, "bold"), anchor="w")
        self._login_title.pack(fill="x")
        tk.Label(card, text="Akun tersimpan lokal di perangkat ini.",
                 bg=PALETTE["panel"], fg=PALETTE["text_dim"],
                 font=("Segoe UI", 9), anchor="w").pack(fill="x", pady=(0, 12))

        def field(label: str, show: str = "") -> tk.Entry:
            tk.Label(card, text=label, bg=PALETTE["panel"],
                     fg=PALETTE["text_dim"], font=("Segoe UI", 9),
                     anchor="w").pack(fill="x", pady=(6, 2))
            entry = tk.Entry(
                card, show=show, bg=PALETTE["panel_alt"],
                fg=PALETTE["text"], insertbackground=PALETTE["text"],
                relief="flat", font=("Segoe UI", 11))
            entry.pack(fill="x", ipady=6)
            entry.bind("<Return>", lambda _e: self._login_submit())
            return entry

        self._login_user = field("Username")
        self._login_pass = field("Sandi", show="*")
        self._login_confirm_label = tk.Label(
            card, text="Ulangi sandi", bg=PALETTE["panel"],
            fg=PALETTE["text_dim"], font=("Segoe UI", 9), anchor="w")
        self._login_confirm = tk.Entry(
            card, show="*", bg=PALETTE["panel_alt"], fg=PALETTE["text"],
            insertbackground=PALETTE["text"], relief="flat",
            font=("Segoe UI", 11))
        self._login_confirm.bind("<Return>", lambda _e: self._login_submit())
        self._login_remember = tk.BooleanVar(value=True)
        tk.Checkbutton(
            card, text="Ingat Perangkat Ini", variable=self._login_remember,
            bg=PALETTE["panel"], fg=PALETTE["text"],
            activebackground=PALETTE["panel"],
            activeforeground=PALETTE["text"], selectcolor=PALETTE["panel_alt"],
            font=("Segoe UI", 10), anchor="w").pack(fill="x", pady=(10, 0))
        self._login_error = tk.Label(
            card, text="", bg=PALETTE["panel"], fg=PALETTE["error"],
            font=("Segoe UI", 9), anchor="w", wraplength=360, justify="left")
        self._login_error.pack(fill="x", pady=(10, 0))
        self._login_submit_button = tk.Button(
            card, text="LOGIN", command=self._login_submit,
            bg=PALETTE["accent"], fg="#ffffff",
            activebackground=PALETTE["accent"], activeforeground="#ffffff",
            relief="flat", pady=8, font=("Segoe UI", 10, "bold"),
            cursor="hand2")
        self._login_submit_button.pack(fill="x", pady=(12, 6))
        self._login_toggle = tk.Button(
            card, text="Belum punya akun? DAFTAR",
            command=self._login_toggle_mode,
            bg=PALETTE["panel"], fg=PALETTE["accent_cyan"],
            activebackground=PALETTE["panel_alt"],
            activeforeground=PALETTE["text"],
            relief="flat", pady=6, font=("Segoe UI", 9, "bold"),
            cursor="hand2")
        self._login_toggle.pack(fill="x")
        tk.Label(card, text=DEV_CONTACT, bg=PALETTE["panel"],
                 fg=PALETTE["text_dim"], font=("Segoe UI", 9),
                 anchor="center").pack(fill="x", pady=(14, 4))
        tk.Button(card, text="Chat WhatsApp Dev",
                  command=lambda: webbrowser.open(DEV_WHATSAPP_URL),
                  bg=PALETTE["panel_alt"], fg=PALETTE["accent_cyan"],
                  activebackground=PALETTE["panel"],
                  activeforeground=PALETTE["text"], relief="flat", pady=6,
                  font=("Segoe UI", 9, "bold"), cursor="hand2").pack(fill="x")
        self._login_user.focus_set()

    def _login_toggle_mode(self) -> None:
        self._login_mode = "register" if self._login_mode == "login" else "login"
        registering = self._login_mode == "register"
        self._login_title.configure(
            text="Daftar Akun" if registering else "Login")
        self._login_submit_button.configure(
            text="DAFTAR" if registering else "LOGIN")
        self._login_toggle.configure(
            text=("Sudah punya akun? LOGIN" if registering
                  else "Belum punya akun? DAFTAR"))
        self._login_error.configure(text="")
        self._login_pass.delete(0, "end")
        self._login_confirm.delete(0, "end")
        if registering:
            self._login_confirm_label.pack(
                fill="x", pady=(6, 2), before=self._login_error)
            self._login_confirm.pack(fill="x", ipady=6, before=self._login_error)
        else:
            self._login_confirm_label.pack_forget()
            self._login_confirm.pack_forget()

    def _login_submit(self) -> None:
        username = self._login_user.get()
        password = self._login_pass.get()
        confirm = self._login_confirm.get()
        self._login_pass.delete(0, "end")
        self._login_confirm.delete(0, "end")
        if self._login_mode == "register" and password != confirm:
            self._login_error.configure(
                text="Sandi dan ulangi sandi tidak sama.")
            return
        try:
            if self._login_mode == "register":
                self.accounts.register(username, password)
            user = self.accounts.authenticate(username, password)
        except AccountError as exc:
            self._login_error.configure(text=str(exc))
            return
        if user is None:
            self._login_error.configure(text="Username atau sandi salah.")
            return
        self.current_session_id, _token = self.accounts.create_session(
            user, remember=bool(self._login_remember.get()))
        self.current_user = user
        self.user_label.configure(text=f"Masuk sebagai: {user}")
        if self._login_frame is not None:
            self._login_frame.destroy()
            self._login_frame = None
        self.show_page(0)
        self._log_dashboard(f"Signed in as {user}.")

    def _logout(self) -> None:
        if self.client is not None:
            try:
                self.client.close()
            except Exception:  # noqa: BLE001
                pass
            self.client = None
        self.accounts.logout_session(self.current_session_id,
                                     self.current_user or "")
        self.current_session_id = None
        self.current_user = None
        self.user_label.configure(text="")
        self._set_chip("DISCONNECTED", False)
        self._show_login()

    def _on_close(self) -> None:
        if self.client is not None:
            try:
                self.client.close()
            except Exception:  # noqa: BLE001
                pass
            self.client = None
        self.destroy()

    def _set_chip(self, text: str, ok: bool) -> None:
        self.status_chip.configure(
            text=text, fg=PALETTE["ok"] if ok else PALETTE["text_dim"]
        )

    # ---------------------------------------------------------- dashboard
    def _page_dashboard(self, parent: tk.Misc) -> Page:
        page = Page(parent, "Dashboard",
                    "Inspect, diagnose, and back up Huawei ONTs - read-only by default.")
        cards = tk.Frame(page, bg=PALETTE["bg"])
        cards.pack(fill="x", padx=12, pady=6)
        self.dash_cards: dict[str, tk.Label] = {}
        for title in ("Device", "Configuration", "Backup", "Diagnostics"):
            card = tk.Frame(cards, bg=PALETTE["panel"], highlightthickness=1,
                            highlightbackground=PALETTE["border"], padx=14, pady=12)
            card.pack(side="left", fill="both", expand=True, padx=4)
            tk.Label(card, text=title, bg=PALETTE["panel"],
                     fg=PALETTE["accent_cyan"], font=("Segoe UI", 10, "bold"),
                     anchor="w").pack(fill="x")
            value = tk.Label(card, text="NOT AVAILABLE", bg=PALETTE["panel"],
                             fg=PALETTE["text"], font=("Segoe UI", 11, "bold"),
                             anchor="w", wraplength=200, justify="left")
            value.pack(fill="x", pady=(6, 0))
            self.dash_cards[title] = value
        target = tk.Frame(page, bg=PALETTE["panel"], highlightthickness=1,
                          highlightbackground=PALETTE["border"], padx=14, pady=12)
        target.pack(fill="x", padx=12, pady=(10, 0))
        _label(target, "IP / host ONT", dim=True).grid(row=0, column=0, sticky="w", pady=3)
        _entry(target, self.var_host, width=28).grid(row=0, column=1, sticky="w", padx=10, pady=3)
        _label(target, "Type router", dim=True).grid(row=1, column=0, sticky="w", pady=3)
        ttk.Combobox(target, textvariable=self.var_router_type, state="readonly",
                     width=16, values=list(BRANDS)).grid(
                         row=1, column=1, sticky="w", padx=10, pady=3)
        _label(target, "Type router dipakai bersama untuk katalog perintah "
                       "Telnet dan petunjuk merek pembaca config.",
               dim=True, size=9).grid(row=2, column=0, columnspan=2, sticky="w", pady=(6, 0))
        _label(page, "Session log", bold=True).pack(anchor="w", padx=12, pady=(10, 0))
        self.dash_log = _text_box(page, height=12)
        return page

    def _log_dashboard(self, message: str) -> None:
        stamp = time.strftime("%H:%M:%S")
        _append_text(self.dash_log, f"[{stamp}] {message}\n")

    def _refresh_dashboard(self) -> None:
        if self.client is not None and self.client.session.authenticated:
            host = self.client.session.host
            model = getattr(self.identity, "model", None) or "connected"
            self.dash_cards["Device"].configure(text=f"{model}\n{host}")
        else:
            self.dash_cards["Device"].configure(text="Not connected")
        self.dash_cards["Configuration"].configure(
            text=self.config_name if self.config_payload else "No file loaded"
        )
        try:
            count = len(self.backups.history())
        except Exception:  # noqa: BLE001
            count = 0
        self.dash_cards["Backup"].configure(
            text=f"{count} backup(s)" if count else "No backups yet"
        )
        self.dash_cards["Diagnostics"].configure(
            text="Ready" if self.command_results else "No data collected"
        )

    # ------------------------------------------------------------- telnet
    def _page_telnet(self, parent: tk.Misc) -> Page:
        page = Page(parent, "Telnet Manager",
                    "Manual authorized credentials only. Used once, never stored or logged.")
        form = tk.Frame(page, bg=PALETTE["bg"])
        form.pack(fill="x", padx=12, pady=6)
        s = self.settings.values
        self.var_port = tk.StringVar(value=str(s["port"]))
        self.var_timeout = tk.StringVar(value=str(s["timeout"]))
        self.var_user = tk.StringVar(value="")
        self.var_cred = tk.StringVar(value="")
        rows = [
            ("Host", self.var_host, ""),
            ("Port", self.var_port, ""),
            ("Timeout (s)", self.var_timeout, ""),
            ("Username", self.var_user, ""),
            ("Password", self.var_cred, "*"),
        ]
        for r, (caption, var, show) in enumerate(rows):
            _label(form, caption, dim=True).grid(row=r, column=0, sticky="w", pady=3)
            _entry(form, var, show=show).grid(row=r, column=1, sticky="w", padx=10, pady=3)
        buttons = tk.Frame(page, bg=PALETTE["bg"])
        buttons.pack(fill="x", padx=12, pady=4)
        _button(buttons, "Connect + Login", self._telnet_connect, accent=True).pack(side="left", padx=3)
        _button(buttons, "Rescan device", self._telnet_rescan).pack(side="left", padx=3)
        _button(buttons, "Disconnect", self._telnet_disconnect, danger=True).pack(side="left", padx=3)

        cmd_row = tk.Frame(page, bg=PALETTE["bg"])
        cmd_row.pack(fill="x", padx=12, pady=4)
        _label(cmd_row, "Terminal command", dim=True).pack(side="left")
        self.var_command = tk.StringVar(value="display version")
        entry = _entry(cmd_row, self.var_command, width=44)
        entry.pack(side="left", padx=10)
        entry.bind("<Return>", lambda _e: self._telnet_send())
        _button(cmd_row, "Send", self._telnet_send).pack(side="left")
        _button(cmd_row, "TEMPEL", self._paste_telnet_command).pack(side="left", padx=3)
        _button(cmd_row, "Ctrl-C", self._telnet_ctrl_c).pack(side="left", padx=3)
        _label(page, "Full terminal: any command you type is sent exactly as typed "
                     "after manual login. Changing commands really run on the device.", dim=True, size=9).pack(
            anchor="w", padx=12)
        # Katalog perintah per merek: hanya tampil sesudah login berhasil.
        self.catalog_frame = tk.Frame(page, bg=PALETTE["panel"],
                                      highlightthickness=1,
                                      highlightbackground=PALETTE["border"])
        _label(self.catalog_frame, "Katalog Perintah Modem (sesudah login)",
               bold=True).pack(anchor="w", padx=10, pady=(8, 2))
        brand_row = tk.Frame(self.catalog_frame, bg=PALETTE["panel"])
        brand_row.pack(fill="x", padx=10, pady=4)
        _label(brand_row, "Merek modem", dim=True).pack(side="left")
        brand_box = ttk.Combobox(brand_row, textvariable=self.var_router_type,
                                 values=list(BRANDS), state="readonly", width=16)
        brand_box.pack(side="left", padx=8)
        _button(brand_row, "SIMPAN PERMANEN", self._catalog_save,
                accent=True).pack(side="left", padx=4)
        _label(self.catalog_frame,
               "Tombol mengirim perintah ke sesi login ini. Perintah bertanda "
               "template sintaksnya beda antar model/firmware: cek parameter "
               "dan peringatan sebelum kirim. Ketik bebas tetap bisa di atas.",
               dim=True, size=9).pack(anchor="w", padx=10)
        canvas = tk.Canvas(self.catalog_frame, bg=PALETTE["panel"],
                           highlightthickness=0, height=230)
        scroll = tk.Scrollbar(self.catalog_frame, command=canvas.yview)
        canvas.configure(yscrollcommand=scroll.set)
        canvas.pack(side="left", fill="both", expand=True, padx=(10, 0), pady=6)
        scroll.pack(side="right", fill="y", pady=6)
        self.catalog_inner = tk.Frame(canvas, bg=PALETTE["panel"])
        canvas.create_window((0, 0), window=self.catalog_inner, anchor="nw")
        self.catalog_inner.bind(
            "<Configure>",
            lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        self._rebuild_catalog()
        # catalog_frame belum di-pack: muncul sesudah login berhasil.
        copy_row = tk.Frame(page, bg=PALETTE["bg"])
        copy_row.pack(fill="x", padx=12, pady=(6, 0))
        _button(copy_row, "SALIN OUTPUT",
                lambda: self._copy_telnet_output(False)).pack(side="left", padx=3)
        _button(copy_row, "SALIN BLOK TERAKHIR",
                lambda: self._copy_telnet_output(True)).pack(side="left", padx=3)
        self.var_copy_status = tk.StringVar(value="")
        _label(copy_row, "", dim=True, size=9).pack(side="left", padx=8)
        copy_row.winfo_children()[-1].configure(textvariable=self.var_copy_status)
        self.telnet_log = _text_box(page, height=10)
        return page

    def _paste_telnet_command(self) -> None:
        try:
            text = self.clipboard_get()
        except tk.TclError:
            return
        self.var_command.set(text.strip())

    def _copy_telnet_output(self, last_block: bool) -> None:
        text = self.telnet_log.get("1.0", "end-1c")
        if last_block:
            text = _last_output_block(text)
        self.clipboard_clear()
        self.clipboard_append(text)
        self.update_idletasks()
        self.var_copy_status.set(
            "Blok terakhir tersalin." if last_block else "Seluruh output tersalin.")

    def _rebuild_catalog(self) -> None:
        for child in self.catalog_inner.winfo_children():
            child.destroy()
        brand = self.var_router_type.get()
        current_group = None
        for cmd in commands_for(brand):
            if cmd.group != current_group:
                current_group = cmd.group
                _label(self.catalog_inner, current_group, bold=True).pack(
                    anchor="w", padx=4, pady=(10, 2))
            row = tk.Frame(self.catalog_inner, bg=PALETTE["panel"])
            row.pack(fill="x", padx=4, pady=2)
            title = cmd.label + (" [template]" if cmd.template else "")
            _button(row, title,
                    lambda c=cmd, r=row: self._catalog_send(c, r),
                    danger=cmd.danger).pack(side="left")
            _label(row, cmd.template_text, dim=True, size=9).pack(side="left", padx=8)
            for param in cmd.params:
                var = tk.StringVar(value=param.default)
                _label(row, param.label, dim=True, size=9).pack(side="left", padx=(8, 2))
                _entry(row, var, width=16).pack(side="left")
                setattr(row, f"param_{param.name}", var)
            if cmd.note:
                _label(self.catalog_inner, cmd.note, dim=True, size=8).pack(
                    anchor="w", padx=12)

    def _catalog_send(self, cmd: CatalogCommand, row: tk.Frame) -> None:
        values = {}
        for param in cmd.params:
            var = getattr(row, f"param_{param.name}", None)
            values[param.name] = var.get() if var is not None else param.default
        self._send_catalog_command(cmd.render(values), cmd.danger, cmd.note)

    def _catalog_save(self) -> None:
        brand = self.var_router_type.get()
        self._send_catalog_command(save_command(brand), True,
                                   f"Simpan permanen konfigurasi {brand}.")

    def _send_catalog_command(self, command: str, danger: bool, note: str) -> None:
        if self.client is None or not self.client.session.authenticated:
            messagebox.showinfo(APP_NAME, "Login Telnet dulu.")
            return
        if danger and not messagebox.askyesno(
                APP_NAME,
                f"Kirim perintah ini ke modem?\n\n{command}\n\n{note}"):
            return
        client = self.client
        _append_text(self.telnet_log, f"\n> {command}\n")
        self.run_async(
            lambda: send_terminal_line(client, command),
            lambda output: _append_text(self.telnet_log, f"{output}\n"),
            lambda m: _append_text(self.telnet_log, f"Command failed: {m}\n"),
        )

    def _show_catalog(self, show: bool) -> None:
        if show:
            self.catalog_frame.pack(fill="x", padx=12, pady=6,
                                    before=self.telnet_log.master)
        else:
            self.catalog_frame.pack_forget()

    def _telnet_connect(self) -> None:
        host = self.var_host.get().strip()
        username = self.var_user.get().strip()
        credential = self.var_cred.get()
        # Wipe the password field immediately; it is never kept around.
        self.var_cred.set("")
        if not username or not credential:
            messagebox.showwarning(APP_NAME, "Enter the authorized username and password.")
            return
        try:
            config = TelnetConfig(
                host=host,
                port=int(self.var_port.get().strip()),
                timeout=float(self.var_timeout.get().strip()),
            )
        except (ValueError, ValidationError) as exc:
            messagebox.showerror(APP_NAME, f"Invalid connection settings: {exc}")
            return
        self.settings.values.update(
            host=config.host, port=config.port, timeout=config.timeout
        )
        self.settings.save()
        _append_text(self.telnet_log, f"Connecting to {config.host}:{config.port} ...\n")

        def work() -> dict[str, Any]:
            client = TelnetClient(config)
            client.connect()
            result = client.login(username, credential)
            results: list[CommandResult] = []
            if result.authenticated:
                commands = [
                    c for c in read_only_commands(result.privilege)
                    if is_read_only_command(c)
                ]
                results = client.execute_many(list(commands))
            return {"client": client, "login": result, "results": results}

        def done(payload: dict[str, Any]) -> None:
            self.client = payload["client"]
            login = payload["login"]
            self.command_results = payload["results"]
            if login.authenticated:
                self._show_catalog(True)
                self.identity = identify_command_results(self.command_results)
                self._set_chip(f"CONNECTED {config.host}", True)
                _append_text(
                    self.telnet_log,
                    f"Login OK. Prompt: {login.prompt or '-'} "
                    f"({login.prompt_kind or 'unknown'}), privilege: {login.privilege}\n",
                )
                for res in self.command_results:
                    _append_text(self.telnet_log, f"\n> {res.command}\n{res.output}\n")
                self._log_dashboard(f"Connected to {config.host}; device scan complete.")
            else:
                self._show_catalog(False)
                self._set_chip("DISCONNECTED", False)
                _append_text(
                    self.telnet_log,
                    f"Device did not authenticate this session: {login.detail}\n",
                )
            self._refresh_dashboard()

        def failed(message: str) -> None:
            self._set_chip("DISCONNECTED", False)
            _append_text(self.telnet_log, f"Connection failed: {message}\n")

        self.run_async(work, done, failed)

    def _telnet_rescan(self) -> None:
        if self.client is None or not self.client.session.authenticated:
            messagebox.showinfo(APP_NAME, "Connect and log in first.")
            return
        client = self.client
        privilege = client.session.privilege

        def work() -> list[CommandResult]:
            commands = [
                c for c in read_only_commands(privilege) if is_read_only_command(c)
            ]
            return client.execute_many(list(commands))

        def done(results: list[CommandResult]) -> None:
            self.command_results = results
            self.identity = identify_command_results(results)
            for res in results:
                _append_text(self.telnet_log, f"\n> {res.command}\n{res.output}\n")
            self._log_dashboard("Device rescan complete.")

        self.run_async(work, done,
                       lambda m: _append_text(self.telnet_log, f"Rescan failed: {m}\n"))

    def _telnet_send(self) -> None:
        command = self.var_command.get()
        if self.client is None or not self.client.session.authenticated:
            messagebox.showinfo(APP_NAME, "Connect and log in first.")
            return
        client = self.client
        self.var_command.set("")
        _append_text(self.telnet_log, f"\n> {command}\n")

        def work() -> str:
            return send_terminal_line(client, command)

        def done(output: str) -> None:
            _append_text(self.telnet_log, f"{output}\n")

        self.run_async(work, done,
                       lambda m: _append_text(self.telnet_log, f"Command failed: {m}\n"))

    def _telnet_ctrl_c(self) -> None:
        if self.client is None or not self.client.session.authenticated:
            messagebox.showinfo(APP_NAME, "Connect and log in first.")
            return
        client = self.client
        _append_text(self.telnet_log, "\n^C\n")
        self.run_async(
            lambda: send_ctrl_c(client),
            lambda output: _append_text(self.telnet_log, f"{output}\n"),
            lambda m: _append_text(self.telnet_log, f"Ctrl-C failed: {m}\n"),
        )

    def _telnet_disconnect(self) -> None:
        if self.client is not None:
            try:
                self.client.close()
            except TelnetError:
                pass
            self.client = None
        self.var_cred.set("")
        self._show_catalog(False)
        self._set_chip("DISCONNECTED", False)
        _append_text(self.telnet_log, "Disconnected. Credentials wiped.\n")
        self._log_dashboard("Disconnected.")
        self._refresh_dashboard()

    # ------------------------------------------------------------- device
    def _page_device(self, parent: tk.Misc) -> Page:
        page = Page(parent, "Device Information",
                    "Observed fields only. Unknown values stay NOT AVAILABLE.")
        _button(page, "Refresh from last scan", self._refresh_device).pack(
            anchor="w", padx=12, pady=4)
        self.device_box = _text_box(page, height=24)
        return page

    def _refresh_device(self) -> None:
        identity = self.identity
        if identity is None:
            _set_text(self.device_box,
                      "No device data yet.\n\nConnect in Telnet Manager; the "
                      "read-only scan fills this page automatically.")
            return
        data = identity.to_dict()
        lines = []
        for key, value in data.items():
            if isinstance(value, list):
                shown = ", ".join(str(v) for v in value) if value else "NOT AVAILABLE"
            else:
                shown = str(value) if value not in (None, "") else "NOT AVAILABLE"
            lines.append(f"{key.replace('_', ' ').title():<22} {shown}")
        _set_text(self.device_box, "\n".join(lines))

    # ------------------------------------------------------------- config
    def _page_config(self, parent: tk.Misc) -> Page:
        page = Page(parent, "Configuration Inspector",
                    "Huawei / ZTE / FiberHome: .xml, .cnfg/.cfg, .bin, .exe. "
                    "All values shown exactly as stored, nothing hidden.")
        _label(page, describe_backup_requirement(), dim=True, size=9).pack(
            anchor="w", padx=12)
        buttons = tk.Frame(page, bg=PALETTE["bg"])
        buttons.pack(fill="x", padx=12, pady=6)
        _label(buttons, "Merek router", dim=True).pack(side="left", padx=3)
        ttk.Combobox(buttons, textvariable=self.var_router_type, state="readonly", width=12,
                     values=list(BRANDS)).pack(side="left", padx=3)
        _button(buttons, "Open config file...", self._config_open, accent=True).pack(side="left", padx=3)
        _button(buttons, "Analyze", self._config_analyze).pack(side="left", padx=3)
        _button(buttons, "Back up loaded file", self._config_backup).pack(side="left", padx=3)
        self.config_box = _text_box(page, height=24)
        return page

    def _config_open(self) -> None:
        path = filedialog.askopenfilename(
            title="Open configuration file",
            filetypes=[("Config / EXE", "*.xml *.cnfg *.cfg *.bin *.exe *.dll *.html"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            payload = Path(path).read_bytes()
        except OSError as exc:
            messagebox.showerror(APP_NAME, f"Cannot read file: {exc}")
            return
        self.config_payload = payload
        self.config_name = Path(path).name
        _set_text(self.config_box,
                  f"Loaded {self.config_name} ({len(payload)} bytes).\n"
                  "Press Analyze. The original file is never modified.")
        self._refresh_dashboard()

    def _config_analyze(self) -> None:
        if not self.config_payload:
            messagebox.showinfo(APP_NAME, "Open a configuration file first.")
            return
        payload, name = self.config_payload, self.config_name
        brand = {"Umum": "auto", "Otomatis": "auto", "Huawei": "huawei",
                 "ZTE": "zte", "FiberHome": "fiberhome"}[self.var_router_type.get()]

        def work() -> str:
            document = read_config(payload, name=name, brand=brand)
            text = document.render(name)
            if document.xml_text:
                text += "\n\n" + analyze_config(
                    document.xml_text.encode("utf-8"), name=name).to_markdown()
            return text

        self.run_async(work, lambda text: _set_text(self.config_box, text, show_all=True),
                       lambda m: messagebox.showerror(APP_NAME, m))

    def _config_backup(self) -> None:
        if not self.config_payload:
            messagebox.showinfo(APP_NAME, "Open a configuration file first.")
            return
        device: dict[str, object] = {}
        if self.identity is not None:
            device = {
                k: v for k, v in self.identity.to_dict().items()
                if k in ("manufacturer", "model", "firmware_version") and v
            }
        try:
            record = self.backups.create(
                self.config_payload,
                label=self.config_name.rsplit(".", 1)[0][:64] or "config",
                device=device,
                operator=str(self.settings.values["operator"]),
            )
            ok, message = self.backups.verify(record.backup_id)
        except BackupError as exc:
            messagebox.showerror(APP_NAME, str(exc))
            return
        _set_text(self.config_box,
                  f"Backup stored: {record.backup_id}\n"
                  f"SHA-256: {record.sha256}\nVerify: {ok} - {message}")
        self._log_dashboard(f"Backup created: {record.backup_id}")
        self._refresh_dashboard()

    # --------------------------------------------------------------- hash
    def _page_hash(self, parent: tk.Misc) -> Page:
        page = Page(parent, "SHA-256 Analyzer", "Hash text or files; compare digests.")
        row = tk.Frame(page, bg=PALETTE["bg"])
        row.pack(fill="x", padx=12, pady=4)
        _label(row, "Text", dim=True).pack(side="left")
        self.var_hash_text = tk.StringVar(value="")
        _entry(row, self.var_hash_text, width=52).pack(side="left", padx=10)
        _button(row, "Hash text", self._hash_text, accent=True).pack(side="left", padx=3)
        _button(row, "Hash file...", self._hash_file).pack(side="left", padx=3)

        row2 = tk.Frame(page, bg=PALETTE["bg"])
        row2.pack(fill="x", padx=12, pady=4)
        _label(row2, "Compare A", dim=True).pack(side="left")
        self.var_hash_a = tk.StringVar(value="")
        _entry(row2, self.var_hash_a, width=34).pack(side="left", padx=8)
        _label(row2, "B", dim=True).pack(side="left")
        self.var_hash_b = tk.StringVar(value="")
        _entry(row2, self.var_hash_b, width=34).pack(side="left", padx=8)
        _button(row2, "Compare", self._hash_compare).pack(side="left", padx=3)

        row3 = tk.Frame(page, bg=PALETTE["bg"])
        row3.pack(fill="x", padx=12, pady=4)
        _button(row3, "Export JSON...", lambda: self._hash_export("json")).pack(side="left", padx=3)
        _button(row3, "Export CSV...", lambda: self._hash_export("csv")).pack(side="left", padx=3)
        _button(row3, "Clear history", self._hash_clear).pack(side="left", padx=3)
        self.hash_box = _text_box(page, height=18)
        return page

    def _hash_show_history(self) -> None:
        lines = [
            f"{item.label}\n  {item.digest}  ({item.size_bytes} bytes)"
            for item in self.hash_analyzer.results
        ]
        _set_text(self.hash_box, "\n".join(lines) or "No hashes yet.")

    def _hash_text(self) -> None:
        text = self.var_hash_text.get()
        result = self.hash_analyzer.add_text("text", text)
        self.var_hash_a.set(result.digest)
        self._hash_show_history()

    def _hash_file(self) -> None:
        path = filedialog.askopenfilename(title="Hash file")
        if not path:
            return

        def work() -> tuple[str, int]:
            return sha256_file(path)

        def done(payload: tuple[str, int]) -> None:
            digest, size = payload
            self.hash_analyzer.add_file(path)
            self.var_hash_b.set(digest)
            self._hash_show_history()
            _append_text(self.hash_box, f"\n{Path(path).name}: {size} bytes\n")

        self.run_async(work, done, lambda m: messagebox.showerror(APP_NAME, m))

    def _hash_compare(self) -> None:
        result = compare_hashes(self.var_hash_a.get(), self.var_hash_b.get())
        verdict = "MATCH" if result.match else "NO MATCH"
        _append_text(
            self.hash_box,
f"\nCompare: {verdict} - {result.note}\n",
        )

    def _hash_export(self, fmt: str) -> None:
        path = filedialog.asksaveasfilename(
            title=f"Export hashes ({fmt})", defaultextension=f".{fmt}"
        )
        if not path:
            return
        try:
            if fmt == "json":
                self.hash_analyzer.export_json(path)
            else:
                self.hash_analyzer.export_csv(path)
        except OSError as exc:
            messagebox.showerror(APP_NAME, str(exc))
            return
        _append_text(self.hash_box, f"\nExported to {path}\n")

    def _hash_clear(self) -> None:
        self.hash_analyzer.clear()
        self._hash_show_history()

    # ------------------------------------------------------------- backup
    def _page_backup(self, parent: tk.Misc) -> Page:
        page = Page(parent, "Backup Manager",
                    "Local backups with SHA-256 manifests. Restore is staged to a file, "
                    "never pushed to the device.")
        _label(page, f"Store: {self.backups.root}", dim=True, size=9).pack(
            anchor="w", padx=12)
        buttons = tk.Frame(page, bg=PALETTE["bg"])
        buttons.pack(fill="x", padx=12, pady=6)
        _button(buttons, "Refresh", self._refresh_backups).pack(side="left", padx=3)
        _button(buttons, "Verify selected", self._backup_verify).pack(side="left", padx=3)
        _button(buttons, "Stage restore to file...", self._backup_stage).pack(side="left", padx=3)
        _button(buttons, "Export index...", self._backup_export).pack(side="left", padx=3)
        self.backup_list = tk.Listbox(
            page, bg=PALETTE["panel"], fg=PALETTE["text"],
            selectbackground=PALETTE["accent"], selectforeground="#ffffff",
            relief="flat", highlightthickness=1,
            highlightbackground=PALETTE["border"], font=("Consolas", 10), height=12,
        )
        self.backup_list.pack(fill="x", padx=12, pady=4)
        self.backup_box = _text_box(page, height=8)
        return page

    def _refresh_backups(self) -> None:
        self.backup_list.delete(0, "end")
        self._backup_ids: list[str] = []
        for record in self.backups.history():
            self._backup_ids.append(record.backup_id)
            self.backup_list.insert(
                "end",
                f"{record.created_at_text}  {record.label}  "
                f"{record.size_bytes} B  {record.sha256[:16]}...  {record.backup_id}",
            )
        if not self._backup_ids:
            _set_text(self.backup_box, "No backups yet. Load a config file and use "
                                       "'Back up loaded file'.")

    def _selected_backup(self) -> str | None:
        selection = self.backup_list.curselection()
        if not selection:
            messagebox.showinfo(APP_NAME, "Select a backup first.")
            return None
        return self._backup_ids[selection[0]]

    def _backup_verify(self) -> None:
        backup_id = self._selected_backup()
        if backup_id is None:
            return
        ok, message = self.backups.verify(backup_id)
        _set_text(self.backup_box, f"{backup_id}\nVerify: {ok} - {message}")

    def _backup_stage(self) -> None:
        backup_id = self._selected_backup()
        if backup_id is None:
            return
        path = filedialog.asksaveasfilename(
            title="Stage verified restore copy (never overwrites)"
        )
        if not path:
            return
        try:
            dest = self.backups.stage_restore(backup_id, path)
        except BackupError as exc:
            messagebox.showerror(APP_NAME, str(exc))
            return
        _set_text(self.backup_box,
                  f"Verified copy staged to {dest}.\nUse the vendor/ISP restore "
                  "procedure; this application does not push files to the device.")

    def _backup_export(self) -> None:
        path = filedialog.asksaveasfilename(
            title="Export backup index", defaultextension=".json"
        )
        if not path:
            return
        try:
            dest = self.backups.export_index(path)
        except OSError as exc:
            messagebox.showerror(APP_NAME, str(exc))
            return
        _set_text(self.backup_box, f"Index exported to {dest} (no payload contents).")

    # -------------------------------------------------------- diagnostics
    def _page_diagnostics(self, parent: tk.Misc) -> Page:
        page = Page(parent, "Network Diagnostics",
                    "Read-only optical / WAN / PPPoE / uptime fields from the last scan.")
        buttons = tk.Frame(page, bg=PALETTE["bg"])
        buttons.pack(fill="x", padx=12, pady=6)
        _button(buttons, "Collect from last scan", self._diag_collect, accent=True).pack(side="left", padx=3)
        _button(buttons, "Probe ports (23/80)", self._diag_probe).pack(side="left", padx=3)
        _button(buttons, "Export report...", self._diag_export).pack(side="left", padx=3)
        self.diag_box = _text_box(page, height=24)
        self._diag_fields: list[Any] = []
        return page

    def _diag_collect(self) -> None:
        outputs = {res.command: res.output for res in self.command_results}
        self._diag_fields = collect_diagnostics(outputs)
        lines = [
            f"[{field.status}] {field.name}: {field.value}"
+ (f"  ({field.source})" if field.source else "")
            for field in self._diag_fields
        ]
        _set_text(self.diag_box, "\n".join(lines))

    def _diag_probe(self) -> None:
        host = self.var_host.get().strip()
        web_port = int(self.settings.values["web_port"])

        def work() -> list[tuple[int, bool, str]]:
            return [
                (port, *probe_tcp(host, port, 3.0))
                for port in (23, web_port)
            ]

        def done(rows: list[tuple[int, bool, str]]) -> None:
            lines = [
                f"[{'PASSED' if ok else 'FAILED'}] {host}:{port} - {message}"
                for port, ok, message in rows
            ]
            _set_text(self.diag_box, "\n".join(lines))

        self.run_async(work, done, lambda m: messagebox.showerror(APP_NAME, m))

    def _diag_export(self) -> None:
        if not self._diag_fields:
            self._diag_collect()
        path = filedialog.asksaveasfilename(
            title="Export diagnostic report", defaultextension=".md"
        )
        if not path:
            return
        report = render_report(
            f"{APP_NAME} diagnostic report",
            {
                "Device": self.identity.to_dict() if self.identity else {},
                "Diagnostics": [field.to_dict() for field in self._diag_fields],
            },
        )
        try:
            Path(path).write_text(redact(report), encoding="utf-8")
        except OSError as exc:
            messagebox.showerror(APP_NAME, str(exc))
            return
        _append_text(self.diag_box, f"\nReport exported to {path}\n")


    # ----------------------------------------------------- lan devices
    def _page_lan_devices(self, parent: tk.Misc) -> Page:
        page = Page(parent, "Perangkat Terhubung",
                    "Ping sweep subnet lokal + tabel ARP komputer ini. Hanya "
                    "IP, MAC, nama host, status; cookie/sesi perangkat lain "
                    "tidak diambil.")
        buttons = tk.Frame(page, bg=PALETTE["bg"])
        buttons.pack(fill="x", padx=12, pady=6)
        _label(buttons, "IP router", dim=True).pack(side="left", padx=3)
        _entry(buttons, self.var_host, width=18).pack(side="left", padx=3)
        _button(buttons, "PINDAI PERANGKAT", self._lan_scan, accent=True).pack(side="left", padx=3)
        self.lan_box = _text_box(page, height=24)
        _set_text(self.lan_box,
                  "Tekan PINDAI PERANGKAT sesudah terhubung ke WiFi/LAN router.")
        return page

    def _lan_scan(self) -> None:
        host = self.var_host.get().strip()
        _set_text(self.lan_box, "Memindai subnet lokal, tunggu sebentar...")
        self.run_async(
            lambda: render_devices(scan_lan(host), host),
            lambda text: _set_text(self.lan_box, text),
            lambda m: messagebox.showerror(APP_NAME, m),
        )

    # ----------------------------------------------------------- recovery
    def _page_recovery(self, parent: tk.Misc) -> Page:
        page = Page(parent, "Access Recovery",
                    "Authorized, non-destructive checks only. No bypass, no escalation.")
        buttons = tk.Frame(page, bg=PALETTE["bg"])
        buttons.pack(fill="x", padx=12, pady=6)
        _button(buttons, "Run recovery checks", self._recovery_run, accent=True).pack(side="left", padx=3)
        _button(buttons, "Export report...", self._recovery_export).pack(side="left", padx=3)
        self.recovery_box = _text_box(page, height=24)
        self._recovery_steps: list[Any] = []
        return page

    def _recovery_run(self) -> None:
        host = self.var_host.get().strip()
        web_port = int(self.settings.values["web_port"])
        telnet_port = int(self.settings.values["port"])

        def credential_probe() -> tuple[bool, str] | None:
            # Only reports the already-authenticated session; never guesses.
            if self.client is not None and self.client.session.authenticated:
                return True, f"authenticated session to {self.client.session.host}"
            return None

        def work() -> list[Any]:
            probe = credential_probe()
            return run_recovery(
                host,
                web_port=web_port,
                telnet_port=telnet_port,
                credential_probe=(lambda: probe) if probe else None,
            )

        def done(steps: list[Any]) -> None:
            self._recovery_steps = steps
            lines = []
            for step in steps:
                lines.append(f"{step.number}. [{step.status}] {step.title}")
                lines.append(f"   {step.detail}")
                if step.evidence:
                    lines.append(f"   Evidence: {step.evidence}")
            _set_text(self.recovery_box, "\n".join(lines))

        self.run_async(work, done, lambda m: messagebox.showerror(APP_NAME, m))

    def _recovery_export(self) -> None:
        if not self._recovery_steps:
            messagebox.showinfo(APP_NAME, "Run the recovery checks first.")
            return
        path = filedialog.asksaveasfilename(
            title="Export recovery report", defaultextension=".md"
        )
        if not path:
            return
        report = render_report(
            f"{APP_NAME} access recovery report",
            {"Steps": [step.to_dict() for step in self._recovery_steps]},
        )
        try:
            Path(path).write_text(redact(report), encoding="utf-8")
        except OSError as exc:
            messagebox.showerror(APP_NAME, str(exc))
            return
        _append_text(self.recovery_box, f"\nReport exported to {path}\n")

    # ----------------------------------------------------------- settings
    def _page_settings(self, parent: tk.Misc) -> Page:
        page = Page(parent, "Application Settings",
                    "Non-secret preferences only. Credentials are never saved.")
        form = tk.Frame(page, bg=PALETTE["bg"])
        form.pack(fill="x", padx=12, pady=6)
        s = self.settings.values
        self.set_host = tk.StringVar(value=str(s["host"]))
        self.set_port = tk.StringVar(value=str(s["port"]))
        self.set_web_port = tk.StringVar(value=str(s["web_port"]))
        self.set_timeout = tk.StringVar(value=str(s["timeout"]))
        self.set_operator = tk.StringVar(value=str(s["operator"]))
        rows = [
            ("Default host", self.set_host),
            ("Telnet port", self.set_port),
            ("Web UI port", self.set_web_port),
            ("Timeout (s)", self.set_timeout),
            ("Operator name", self.set_operator),
        ]
        for r, (caption, var) in enumerate(rows):
            _label(form, caption, dim=True).grid(row=r, column=0, sticky="w", pady=3)
            _entry(form, var).grid(row=r, column=1, sticky="w", padx=10, pady=3)
        _button(page, "Save settings", self._settings_save, accent=True).pack(
            anchor="w", padx=12, pady=8)
        _label(page, f"Settings file: {self.settings.path}", dim=True, size=9).pack(
            anchor="w", padx=12)
        _label(page, f"Backup store: {self.backups.root}", dim=True, size=9).pack(
            anchor="w", padx=12)
        _label(page, "Pembaruan Aplikasi", size=11).pack(
            anchor="w", padx=12, pady=(14, 4))
        self.update_status = tk.StringVar(
            value=f"Versi terinstall: v{__version__}")
        _label(page, "", dim=True).pack(anchor="w", padx=12)
        tk.Label(page, textvariable=self.update_status, bg=PALETTE["bg"],
                 fg=PALETTE["text_dim"], wraplength=640,
                 justify="left").pack(anchor="w", padx=12)
        upd_row = tk.Frame(page, bg=PALETTE["bg"])
        upd_row.pack(fill="x", padx=12, pady=4)
        _button(upd_row, "CEK UPDATE", self._check_update).pack(
            side="left", padx=(0, 6))
        self.update_download_btn = _button(
            upd_row, "DOWNLOAD EXE BARU", self._open_update_download)
        self._update_url = ""
        _label(page, "Device Manager (sesi login lokal)", size=11).pack(
            anchor="w", padx=12, pady=(14, 4))
        self.dm_box = _text_box(page, height=10)
        dm_row = tk.Frame(page, bg=PALETTE["bg"])
        dm_row.pack(fill="x", padx=12, pady=4)
        _button(dm_row, "Muat ulang sesi",
                self._refresh_device_manager).pack(side="left", padx=(0, 6))
        _button(dm_row, "Logout perangkat ini",
                self._logout).pack(side="left", padx=(0, 6))
        self.dm_admin_row = tk.Frame(page, bg=PALETTE["bg"])
        self.dm_admin_row.pack(fill="x", padx=12, pady=2)
        _button(self.dm_admin_row, "Cabut sesi terpilih (admin)",
                self._dm_revoke_selected).pack(side="left", padx=(0, 6))
        _button(self.dm_admin_row, "Logout semua (admin)",
                self._dm_logout_all).pack(side="left", padx=(0, 6))
        cfg = tk.Frame(page, bg=PALETTE["bg"])
        cfg.pack(fill="x", padx=12, pady=4)
        _label(cfg, "Masa berlaku sesi (hari)", dim=True).grid(
            row=0, column=0, sticky="w", pady=2)
        self.dm_days = tk.StringVar(value=str(self.accounts.session_days))
        _entry(cfg, self.dm_days).grid(row=0, column=1, sticky="w", padx=8)
        _label(cfg, "Batas perangkat per akun", dim=True).grid(
            row=1, column=0, sticky="w", pady=2)
        self.dm_max = tk.StringVar(value=str(self.accounts.max_devices))
        _entry(cfg, self.dm_max).grid(row=1, column=1, sticky="w", padx=8)
        _button(cfg, "Simpan pengaturan sesi",
                self._dm_save_config).grid(row=2, column=1, sticky="w",
                                           padx=8, pady=4)
        return page

    def _refresh_device_manager(self) -> None:
        import datetime

        def fmt(ts: int) -> str:
            return datetime.datetime.fromtimestamp(ts).strftime(
                "%Y-%m-%d %H:%M")

        lines = []
        self._dm_session_ids = []
        for info in self.accounts.list_sessions():
            self._dm_session_ids.append(info.session_id)
            status = "AKTIF" if info.active else (
                "DICABUT" if info.revoked else "KEDALUWARSA")
            marker = " (perangkat ini)" if (
                info.session_id == self.current_session_id) else ""
            lines.append(
                f"[{len(self._dm_session_ids)}] {info.username} - "
                f"{info.device_name} ({info.device_model}){marker}\n"
                f"    status {status}, login terakhir "
                f"{fmt(info.last_login_at)}, kedaluwarsa "
                f"{fmt(info.expires_at)}")
        if not lines:
            lines.append("Belum ada sesi login.")
        if self.current_user and is_dev_username(self.current_user):
            lines.append("\nAkun lokal: " +
                         ", ".join(self.accounts.list_users()))
            lines.append("Riwayat login terakhir:")
            for user, event, dev, at in self.accounts.login_history(20):
                lines.append(f"  {fmt(at)} {user} {event} di {dev}")
            lines.append(
                "\nAdmin: gunakan tombol Cabut sesi terpilih / "
                "Logout semua di bawah.")
        _set_text(self.dm_box, "\n".join(lines))

    def _dm_revoke_selected(self) -> None:
        if not (self.current_user and is_dev_username(self.current_user)):
            messagebox.showinfo(APP_NAME, "Hanya admin dev.")
            return
        from tkinter import simpledialog

        number = simpledialog.askinteger(
            APP_NAME, "Nomor sesi yang dicabut (lihat daftar):", parent=self)
        ids = getattr(self, "_dm_session_ids", [])
        if number and 1 <= number <= len(ids):
            self.accounts.revoke_session(ids[number - 1])
            self._refresh_device_manager()

    def _dm_logout_all(self) -> None:
        if not (self.current_user and is_dev_username(self.current_user)):
            messagebox.showinfo(APP_NAME, "Hanya admin dev.")
            return
        count = self.accounts.logout_all()
        messagebox.showinfo(APP_NAME, f"{count} sesi dicabut.")
        self._refresh_device_manager()

    def _dm_save_config(self) -> None:
        try:
            days = max(1, int(self.dm_days.get().strip()))
            limit = max(1, int(self.dm_max.get().strip()))
        except ValueError:
            messagebox.showerror(APP_NAME, "Angka tidak valid.")
            return
        self.accounts.set_setting("session_days", days)
        self.accounts.set_setting("max_devices", limit)
        messagebox.showinfo(APP_NAME, "Pengaturan sesi disimpan.")

    def _settings_save(self) -> None:
        try:
            config = TelnetConfig(
                host=self.set_host.get().strip(),
                port=int(self.set_port.get().strip()),
                timeout=float(self.set_timeout.get().strip()),
            )
            web_port = int(self.set_web_port.get().strip())
            if not 1 <= web_port <= 65535:
                raise ValidationError("web port must be within 1..65535")
        except (ValueError, ValidationError) as exc:
            messagebox.showerror(APP_NAME, f"Invalid settings: {exc}")
            return
        self.settings.values.update(
            host=config.host,
            port=config.port,
            timeout=config.timeout,
            web_port=web_port,
            operator=self.set_operator.get().strip()[:64] or "local-operator",
        )
        try:
            self.settings.save()
        except OSError as exc:
            messagebox.showerror(APP_NAME, f"Cannot save settings: {exc}")
            return
        self.var_host.set(config.host)
        self.var_port.set(str(config.port))
        self.var_timeout.set(str(config.timeout))
        messagebox.showinfo(APP_NAME, "Settings saved (no credentials stored).")

    # -------------------------------------------------------------- about
    def _page_about(self, parent: tk.Misc) -> Page:
        page = Page(parent, "About")
        text = (
            f"{APP_NAME} {__version__} (Tkinter edition)\n"
            f"Publisher: {APP_PUBLISHER}\n\n"
            "Authorized inspection, diagnostics and backup toolkit for Huawei "
            "ONT CPE devices reached over Telnet or the local Web UI.\n\n"
            "Security posture:\n"
            "- Read-only inspection plus explicit, operator-approved backups.\n"
            "- Manual authorized credentials only; used once, never stored "
            "or logged.\n"
            "- Full manual terminal after login; typed commands run as typed.\n"
            "- No credential bypass, no hash replacement, no privilege "
            "escalation.\n"
            "- Unknown device fields are reported as NOT AVAILABLE / "
            "NOT TESTED, never guessed.\n\n"
            "This Tkinter edition exists because PySide6/Qt6 does not load "
            "under Winlator. The Qt edition remains the desktop build."
        )
        box = _text_box(page, height=22)
        _set_text(box, text + "\n\n" + DEV_CONTACT)
        _button(page, "Chat WhatsApp Dev",
                lambda: webbrowser.open(DEV_WHATSAPP_URL)).pack(
                    anchor="w", padx=12, pady=6)
        _button(page, "CEK UPDATE", self._check_update).pack(
            anchor="w", padx=12, pady=6)
        return page

    # -------------------------------------------------------------- update
    def _check_update(self) -> None:
        if hasattr(self, "update_status"):
            self.update_status.set("Memeriksa GitHub Release terbaru...")

        def done(info) -> None:
            if info.update_available:
                self._update_url = info.asset_url or info.release_url
                message = (f"Versi baru tersedia: v{info.latest_version} "
                           f"(terinstall v{info.current_version}).\n"
                           f"Download: {self._update_url}")
                if hasattr(self, "update_status"):
                    self.update_status.set(message)
                    self.update_download_btn.pack(side="left", padx=(0, 6))
                if messagebox.askyesno(APP_NAME, message +
                                       "\n\nBuka tautan download sekarang?"):
                    webbrowser.open(self._update_url)
            else:
                message = f"Sudah versi terbaru: v{info.current_version}."
                if hasattr(self, "update_status"):
                    self.update_status.set(message)
                messagebox.showinfo(APP_NAME, message)

        def failed(message: str) -> None:
            if hasattr(self, "update_status"):
                self.update_status.set(f"Cek update gagal: {message}")
            messagebox.showerror(APP_NAME, f"Cek update gagal: {message}")

        self.run_async(lambda: check_update(__version__, ".exe"),
                       done, failed)

    def _open_update_download(self) -> None:
        if getattr(self, "_update_url", ""):
            webbrowser.open(self._update_url)


def create_application_tk() -> MainWindowTk:
    """Construct the Tkinter main window (does not start the main loop)."""
    return MainWindowTk()


def run_tk() -> int:
    """Launch the Tkinter interface. Returns a process exit code."""
    window = create_application_tk()
    window.mainloop()
    return 0


__all__ = ["NAV_ENTRIES", "MainWindowTk", "create_application_tk", "run_tk",
           "is_read_only_command", "send_terminal_line", "send_ctrl_c", "TkSettings"]
