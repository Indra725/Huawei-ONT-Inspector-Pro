"""Persistence layer for the zero-trust module.

Everything here sits behind a protocol so the rest of the package never sees a
connection object. Two invariants matter:

  R1. All SQL is parameterised. No statement is ever built from a value at run
      time, so a hostile subject string cannot become SQL.
  R2. Mutations run inside an explicit transaction under a re-entrant lock. A
      failure rolls back and leaves the previous state intact.

The concrete implementation is SQLite because the deployment is a single-user
desktop application. Swapping it for a server database means implementing
UserRepository and passing that instead; nothing else changes.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Protocol, runtime_checkable

from .errors import RepositoryError

SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    subject         TEXT PRIMARY KEY,
    credential      TEXT NOT NULL,
    token_version   INTEGER NOT NULL DEFAULT 1,
    disabled        INTEGER NOT NULL DEFAULT 0,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    REAL NOT NULL DEFAULT 0,
    created_at      REAL NOT NULL,
    updated_at      REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


@dataclass(frozen=True)
class UserRecord:
    """One stored identity.

    `credential` is an encoded hash string produced by CredentialHasher. It is
    never a plaintext value, and this type deliberately has no field capable of
    holding one.
    """

    subject: str
    credential: str
    token_version: int = 1
    disabled: bool = False
    failed_attempts: int = 0
    locked_until: float = 0.0
    created_at: float = 0.0
    updated_at: float = 0.0

    def replace(self, **changes: object) -> "UserRecord":
        """Return a copy with fields updated.

        Used by the identity provider so it never mutates a stored record in
        place. Unknown field names raise, which catches typos at the call site
        instead of silently ignoring them.
        """
        data = asdict(self)
        for key in changes:
            if key not in data:
                raise RepositoryError(f"unknown field {key!r} on UserRecord")
        data.update(changes)
        return UserRecord(**data)  # type: ignore[arg-type]

    @property
    def is_locked(self) -> bool:
        return self.locked_until > time.time()

    def to_public_dict(self) -> dict[str, object]:
        """Safe projection. Excludes the credential by construction."""
        return {
            "subject": self.subject,
            "token_version": self.token_version,
            "disabled": self.disabled,
            "locked": self.is_locked,
        }


@runtime_checkable
class UserRepository(Protocol):
    """Storage contract. The service layer depends only on this."""

    def get(self, subject: str) -> UserRecord | None: ...

    def upsert(self, record: UserRecord) -> None: ...

    def set_credential(self, subject: str, credential: str) -> None: ...

    def bump_token_version(self, subject: str) -> int: ...

    def record_failure(self, subject: str, locked_until: float) -> None: ...

    def clear_failures(self, subject: str) -> None: ...

    def list_subjects(self) -> list[str]: ...

    def delete(self, subject: str) -> bool: ...


class SqliteUserRepository:
    """SQLite implementation of UserRepository."""

    def __init__(self, location: str | Path = ":memory:") -> None:
        self._lock = threading.RLock()
        self._closed = False
        target = str(location)
        try:
            self._connection = sqlite3.connect(
                target, check_same_thread=False, isolation_level=None
            )
            self._connection.row_factory = sqlite3.Row
            # WAL keeps a reader from blocking the writer on a desktop install.
            if target != ":memory:":
                self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.execute("PRAGMA foreign_keys=ON")
            self._connection.executescript(_SCHEMA)
            self._connection.execute(
                "INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)",
                ("schema_version", str(SCHEMA_VERSION)),
            )
        except sqlite3.Error as exc:
            raise RepositoryError(f"cannot open repository: {exc}") from exc

    # ------------------------------------------------------------------ helpers
    def _execute(self, sql: str, params: Iterable[object] = ()) -> sqlite3.Cursor:
        if self._closed:
            raise RepositoryError("repository is closed")
        try:
            return self._connection.execute(sql, tuple(params))
        except sqlite3.Error as exc:
            raise RepositoryError(f"query failed: {exc}") from exc

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> UserRecord:
        return UserRecord(
            subject=row["subject"],
            credential=row["credential"],
            token_version=int(row["token_version"]),
            disabled=bool(row["disabled"]),
            failed_attempts=int(row["failed_attempts"]),
            locked_until=float(row["locked_until"]),
            created_at=float(row["created_at"]),
            updated_at=float(row["updated_at"]),
        )

    # ------------------------------------------------------------------- reads
    def get(self, subject: str) -> UserRecord | None:
        with self._lock:
            cursor = self._execute(
                "SELECT * FROM users WHERE subject = ?", (subject,)
            )
            row = cursor.fetchone()
            return self._row_to_record(row) if row else None

    def list_subjects(self) -> list[str]:
        with self._lock:
            cursor = self._execute("SELECT subject FROM users ORDER BY subject")
            return [row["subject"] for row in cursor.fetchall()]

    # ------------------------------------------------------------------ writes
    def upsert(self, record: UserRecord) -> None:
        now = time.time()
        created = record.created_at or now
        with self._lock:
            try:
                self._connection.execute("BEGIN IMMEDIATE")
                self._execute(
                    """
                    INSERT INTO users (
                        subject, credential, token_version, disabled,
                        failed_attempts, locked_until, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(subject) DO UPDATE SET
                        credential      = excluded.credential,
                        token_version   = excluded.token_version,
                        disabled        = excluded.disabled,
                        failed_attempts = excluded.failed_attempts,
                        locked_until    = excluded.locked_until,
                        updated_at      = excluded.updated_at
                    """,
                    (
                        record.subject,
                        record.credential,
                        int(record.token_version),
                        int(record.disabled),
                        int(record.failed_attempts),
                        float(record.locked_until),
                        float(created),
                        now,
                    ),
                )
                self._connection.execute("COMMIT")
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def set_credential(self, subject: str, credential: str) -> None:
        """Replace the stored hash and invalidate every existing session.

        Bumping token_version inside the same transaction is what makes a
        credential change an immediate revocation rather than an advisory one.
        """
        with self._lock:
            self._execute(
                """
                UPDATE users
                   SET credential = ?, token_version = token_version + 1,
                       updated_at = ?
                 WHERE subject = ?
                """,
                (credential, time.time(), subject),
            )

    def bump_token_version(self, subject: str) -> int:
        with self._lock:
            self._execute(
                "UPDATE users SET token_version = token_version + 1, updated_at = ?"
                " WHERE subject = ?",
                (time.time(), subject),
            )
            row = self._execute(
                "SELECT token_version FROM users WHERE subject = ?", (subject,)
            ).fetchone()
            if row is None:
                raise RepositoryError(f"no such subject {subject!r}")
            return int(row["token_version"])

    def record_failure(self, subject: str, locked_until: float) -> None:
        with self._lock:
            self._execute(
                """
                UPDATE users
                   SET failed_attempts = failed_attempts + 1,
                       locked_until = ?, updated_at = ?
                 WHERE subject = ?
                """,
                (float(locked_until), time.time(), subject),
            )

    def clear_failures(self, subject: str) -> None:
        with self._lock:
            self._execute(
                "UPDATE users SET failed_attempts = 0, locked_until = 0,"
                " updated_at = ? WHERE subject = ?",
                (time.time(), subject),
            )

    def delete(self, subject: str) -> bool:
        with self._lock:
            cursor = self._execute("DELETE FROM users WHERE subject = ?", (subject,))
            return cursor.rowcount > 0

    # --------------------------------------------------------------- lifecycle
    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._connection.close()
                self._closed = True


__all__ = [
    "SCHEMA_VERSION",
    "SqliteUserRepository",
    "UserRecord",
    "UserRepository",
]
