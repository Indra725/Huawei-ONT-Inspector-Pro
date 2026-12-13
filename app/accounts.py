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
import os
import sqlite3
import time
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
    "DEV_USERNAME",
    "is_dev_username",
    "verify_dev_password",
]
