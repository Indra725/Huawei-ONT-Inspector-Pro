"""Local application accounts: login / register gate for the GUI.

Accounts are stored locally on the device in SQLite.  Passwords are never
stored in plain text: each registered account gets a random salt and a
PBKDF2-HMAC-SHA256 derived hash.

A fixed developer account also exists so the application owner can always
sign in.  Only its salt and derived hash are embedded here -- never the
password itself -- and verification recomputes the hash and compares in
constant time.  Registering a new account can never overwrite (or shadow)
the developer account: its username is reserved.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import platform
import secrets
import socket
import sqlite3
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from .logging_setup import app_data_dir

# --- developer account (hash only, no plain-text password anywhere) -------
DEV_USERNAME = "admin"
_DEV_SALT_HEX = "646166666979616e65742d6465762d7631"
_DEV_HASH_HEX = "bead973656f026b1b1405c8b5f03c48fd36ee8bf2774623961ec8198c9952bbb"

_ITERATIONS = 120_000
_DKLEN = 32
_MIN_PASSWORD_LEN = 4
_MAX_USERNAME_LEN = 64
DEFAULT_SESSION_DAYS = 30
DEFAULT_MAX_DEVICES = 10


@dataclass(frozen=True)
class SessionInfo:
    session_id: str
    username: str
    device_name: str
    device_model: str
    created_at: int
    last_login_at: int
    expires_at: int
    revoked: bool

    @property
    def active(self) -> bool:
        return not self.revoked and self.expires_at > int(time.time())


def device_name() -> str:
    return socket.gethostname() or "Perangkat ini"


def device_model() -> str:
    return f"{platform.system()} {platform.release()}".strip()


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class AccountError(ValueError):
    """Registration / account problem shown to the user."""


def _derive(password: str, salt: bytes, iterations: int = _ITERATIONS) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations, dklen=_DKLEN
    )


def _normalise(username: str) -> tuple[str, str]:
    """Return (display, key); key is the case-insensitive uniqueness key."""
    display = (username or "").strip()
    if not display:
        raise AccountError("Username tidak boleh kosong.")
    if len(display) > _MAX_USERNAME_LEN:
        raise AccountError("Username terlalu panjang.")
    if any(ch.isspace() for ch in display):
        raise AccountError("Username tidak boleh mengandung spasi.")
    return display, display.lower()


def is_dev_username(username: str) -> bool:
    return (username or "").strip().lower() == DEV_USERNAME


def verify_dev_password(password: str) -> bool:
    """Constant-time check against the embedded developer hash."""
    if not password:
        return False
    candidate = _derive(password, bytes.fromhex(_DEV_SALT_HEX))
    return hmac.compare_digest(candidate.hex(), _DEV_HASH_HEX)


class AccountStore:
    """SQLite-backed local account store (registered users only)."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path else app_data_dir() / "accounts.db"
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username_key TEXT PRIMARY KEY,
                    username     TEXT NOT NULL,
                    salt_hex     TEXT NOT NULL,
                    hash_hex     TEXT NOT NULL,
                    iterations   INTEGER NOT NULL,
                    created_at   INTEGER NOT NULL
                )
                """
            )
            # Compatible migration: old accounts.db gains session tables.
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    username_key TEXT NOT NULL,
                    username TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    device_name TEXT NOT NULL,
                    device_model TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    last_login_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS login_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL,
                    event TEXT NOT NULL,
                    device_name TEXT NOT NULL,
                    at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(str(self.db_path))

    # ------------------------------------------------------------- register
    def register(self, username: str, password: str) -> str:
        """Create a local account. Returns the display username.

        Raises AccountError for a reserved/duplicate username or a weak
        password.  The developer username is reserved and can never be
        registered or overwritten.
        """
        display, key = _normalise(username)
        if key == DEV_USERNAME:
            raise AccountError("Username tersebut sudah dipakai.")
        if not password or len(password) < _MIN_PASSWORD_LEN:
            raise AccountError(
                f"Sandi minimal {_MIN_PASSWORD_LEN} karakter."
            )
        salt = os.urandom(16)
        digest = _derive(password, salt)
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO users VALUES (?, ?, ?, ?, ?, ?)",
                    (key, display, salt.hex(), digest.hex(),
                     _ITERATIONS, int(time.time())),
                )
        except sqlite3.IntegrityError:
            raise AccountError("Username sudah terdaftar.") from None
        return display

    # ---------------------------------------------------------------- login
    def authenticate(self, username: str, password: str) -> str | None:
        """Return the display username on success, else None.

        The developer account is checked against its embedded hash; other
        accounts against their stored salt+hash.  Comparison is constant
        time and an unknown username still costs one derivation so timing
        does not reveal which usernames exist.
        """
        try:
            _display, key = _normalise(username)
        except AccountError:
            return None
        if not password:
            return None
        if key == DEV_USERNAME:
            return DEV_USERNAME if verify_dev_password(password) else None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT username, salt_hex, hash_hex, iterations "
                "FROM users WHERE username_key = ?",
                (key,),
            ).fetchone()
        if row is None:
            _derive(password, b"daffiyanet-unknown-user")
            return None
        display, salt_hex, hash_hex, iterations = row
        candidate = _derive(password, bytes.fromhex(salt_hex), int(iterations))
        if hmac.compare_digest(candidate.hex(), hash_hex):
            return display
        return None

    # ------------------------------------------------------------ settings
    def get_setting(self, key: str, default: int) -> int:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT value FROM app_settings WHERE key = ?", (key,)
            ).fetchone()
        try:
            return int(row[0]) if row else default
        except (TypeError, ValueError):
            return default

    def set_setting(self, key: str, value: int) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO app_settings VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, str(int(value))),
            )

    @property
    def session_days(self) -> int:
        return max(1, self.get_setting("session_days", DEFAULT_SESSION_DAYS))

    @property
    def max_devices(self) -> int:
        return max(1, self.get_setting("max_devices", DEFAULT_MAX_DEVICES))

    def record_history(self, username: str, event: str,
                       dev_name: str | None = None) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO login_history(username, event, device_name, at) "
                "VALUES (?, ?, ?, ?)",
                (username, event, dev_name or device_name(), int(time.time())),
            )

    def login_history(self, limit: int = 50) -> list[tuple[str, str, str, int]]:
        with self._connect() as conn:
            return conn.execute(
                "SELECT username, event, device_name, at FROM login_history "
                "ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()

    # ------------------------------------------------------------- sessions
    @property
    def session_file(self) -> Path:
        return self.db_path.parent / "session.json"

    def create_session(self, username: str, dev_name: str | None = None,
                       dev_model: str | None = None,
                       remember: bool = False) -> tuple[str, str]:
        """Create a unique local session; returns (session_id, token).

        Only the SHA-256 hash of the token is stored in SQLite.  The raw
        token is written to the restricted session file only when the user
        chose "Ingat Perangkat Ini".
        """
        display, key = _normalise(username)
        now = int(time.time())
        session_id = uuid.uuid4().hex
        token = secrets.token_urlsafe(32)
        expires = now + self.session_days * 86400
        with self._connect() as conn:
            active = conn.execute(
                "SELECT session_id FROM sessions WHERE username_key = ? "
                "AND revoked = 0 AND expires_at > ? "
                "ORDER BY last_login_at ASC", (key, now),
            ).fetchall()
            excess = len(active) - self.max_devices + 1
            for (old_id,) in active[:max(0, excess)]:
                conn.execute(
                    "UPDATE sessions SET revoked = 1 WHERE session_id = ?",
                    (old_id,))
            conn.execute(
                "INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)",
                (session_id, key, display, _token_hash(token),
                 dev_name or device_name(), dev_model or device_model(),
                 now, now, expires),
            )
        self.record_history(display, "login", dev_name)
        if remember:
            self._write_session_file(session_id, display, token)
        else:
            self.clear_remembered()
        return session_id, token

    def _write_session_file(self, session_id: str, username: str,
                            token: str) -> None:
        path = self.session_file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(
            {"session_id": session_id, "username": username, "token": token}),
            encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def clear_remembered(self) -> None:
        try:
            self.session_file.unlink()
        except OSError:
            pass

    def validate_token(self, session_id: str, token: str) -> str | None:
        if not session_id or not token:
            return None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT username, token_hash, expires_at, revoked "
                "FROM sessions WHERE session_id = ?", (session_id,),
            ).fetchone()
        if row is None or row[3] or row[2] <= int(time.time()):
            return None
        if not hmac.compare_digest(_token_hash(token), row[1]):
            return None
        return row[0]

    def auto_login(self) -> tuple[str, str] | None:
        """Remember-me auto login with token rotation.

        Returns (username, session_id) or None.  A valid token is rotated
        on every auto login so a copied old token cannot be replayed.
        """
        try:
            data = json.loads(self.session_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        session_id = str(data.get("session_id", ""))
        token = str(data.get("token", ""))
        user = self.validate_token(session_id, token)
        if user is None:
            self.clear_remembered()
            return None
        new_token = secrets.token_urlsafe(32)
        now = int(time.time())
        with self._connect() as conn:
            conn.execute(
                "UPDATE sessions SET token_hash = ?, last_login_at = ?, "
                "expires_at = ? WHERE session_id = ?",
                (_token_hash(new_token), now,
                 now + self.session_days * 86400, session_id),
            )
        self._write_session_file(session_id, user, new_token)
        self.record_history(user, "auto-login")
        return user, session_id

    def logout_session(self, session_id: str | None,
                       username: str = "") -> None:
        if session_id:
            with self._connect() as conn:
                conn.execute(
                    "UPDATE sessions SET revoked = 1 WHERE session_id = ?",
                    (session_id,))
        self.clear_remembered()
        if username:
            self.record_history(username, "logout")

    def revoke_session(self, session_id: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE sessions SET revoked = 1 WHERE session_id = ?",
                (session_id,))
        # If the revoked session is the remembered one on this device,
        # drop the local token too.
        try:
            data = json.loads(self.session_file.read_text(encoding="utf-8"))
            if data.get("session_id") == session_id:
                self.clear_remembered()
        except (OSError, ValueError):
            pass

    def logout_all(self, username: str | None = None) -> int:
        with self._connect() as conn:
            if username:
                cur = conn.execute(
                    "UPDATE sessions SET revoked = 1 WHERE username_key = ? "
                    "AND revoked = 0", (username.strip().lower(),))
            else:
                cur = conn.execute(
                    "UPDATE sessions SET revoked = 1 WHERE revoked = 0")
            count = cur.rowcount
        self.clear_remembered()
        return count

    def list_sessions(self) -> list[SessionInfo]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT session_id, username, device_name, device_model, "
                "created_at, last_login_at, expires_at, revoked "
                "FROM sessions ORDER BY last_login_at DESC"
            ).fetchall()
        return [SessionInfo(r[0], r[1], r[2], r[3], r[4], r[5], r[6],
                            bool(r[7])) for r in rows]

    def list_users(self) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT username FROM users ORDER BY username").fetchall()
        return [DEV_USERNAME] + [r[0] for r in rows]


    def is_registered(self, username: str) -> bool:
        try:
            _display, key = _normalise(username)
        except AccountError:
            return False
        if key == DEV_USERNAME:
            return True
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM users WHERE username_key = ?", (key,)
            ).fetchone()
        return row is not None


__all__ = [
    "AccountError",
    "AccountStore",
    "DEFAULT_MAX_DEVICES",
    "DEFAULT_SESSION_DAYS",
    "DEV_USERNAME",
    "SessionInfo",
    "device_model",
    "device_name",
    "is_dev_username",
    "verify_dev_password",
]
