"""Append-only audit log with a hash chain.

Each record stores the digest of the previous record, so removing, reordering
or editing any line breaks verification from that point on. This is tamper
*evidence*, not tamper prevention: an attacker with write access to the file can
truncate it or rewrite the whole chain from scratch. It makes quiet edits
detectable, which is a different and weaker property, and the module says so
rather than implying more.

Invariants:

  A1. A record is redacted before it is serialised and before it is hashed, so
      a secret cannot reach the file even inside a digest.
  A2. The chain is a single linked list rooted at GENESIS. Any gap is reported.
  A3. Writes are serialised under a lock and appended with a single write call,
      so two threads cannot interleave halves of a record.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from ..security import redact
from .errors import AuditError

GENESIS = "0" * 64


@dataclass(frozen=True)
class AuditEvent:
    """One decision or authentication outcome."""

    action: str
    subject: str | None
    allowed: bool
    reason: str = ""
    resource: str = ""
    detail: dict[str, str] = field(default_factory=dict)
    timestamp: float = 0.0

    def to_payload(self) -> dict[str, object]:
        return {
            "ts": round(self.timestamp or time.time(), 6),
            "action": self.action,
            "subject": self.subject,
            "allowed": self.allowed,
            "reason": self.reason,
            "resource": self.resource,
            "detail": dict(self.detail),
        }


@dataclass(frozen=True)
class ChainStatus:
    valid: bool
    records: int
    first_bad_index: int | None = None
    detail: str = ""


class AuditLog:
    """Hash-chained JSONL writer.

    `path=None` keeps the log in memory, which is what the tests and the
    self-test use so they never touch the operator's audit file.
    """

    def __init__(self, path: str | Path | None = None, *, fsync: bool = False) -> None:
        self._lock = threading.RLock()
        self._path = Path(path) if path else None
        self._fsync = fsync
        self._last_digest = GENESIS
        self._records = 0
        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._last_digest, self._records = self._resume_chain()

    # --------------------------------------------------------------- internals
    def _resume_chain(self) -> tuple[str, int]:
        """Continue an existing chain rather than starting a second one."""
        assert self._path is not None
        if not self._path.exists():
            return GENESIS, 0
        digest = GENESIS
        count = 0
        try:
            with self._path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError as exc:
                        raise AuditError(f"corrupt audit record at line {count + 1}") from exc
                    digest = str(entry.get("digest", GENESIS))
                    count += 1
        except OSError as exc:
            raise AuditError(f"cannot read audit log: {exc}") from exc
        return digest, count

    @staticmethod
    def _digest(previous: str, payload_json: str) -> str:
        return hashlib.sha256(f"{previous}\n{payload_json}".encode("utf-8")).hexdigest()

    # ------------------------------------------------------------------ writes
    def record(
        self,
        action: str,
        subject: str | None,
        allowed: bool,
        *,
        reason: str = "",
        resource: str = "",
        detail: dict[str, str] | None = None,
    ) -> str:
        """Append one record and return its digest."""
        event = AuditEvent(
            action=str(action),
            subject=None if subject is None else str(subject),
            allowed=bool(allowed),
            reason=str(reason),
            resource=str(resource),
            detail={str(k): str(v) for k, v in (detail or {}).items()},
            timestamp=time.time(),
        )
        payload = event.to_payload()
        # A1: redact before hashing, so a leaked credential cannot be recovered
        # from the digest either.
        payload["detail"] = {
            redact(key): redact(value) for key, value in payload["detail"].items()  # type: ignore[union-attr]
        }
        payload["reason"] = redact(payload["reason"])

        with self._lock:
            payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
            digest = self._digest(self._last_digest, payload_json)
            entry = {"payload": payload, "previous": self._last_digest, "digest": digest}

            if self._path is not None:
                line = json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n"
                try:
                    with self._path.open("a", encoding="utf-8") as handle:
                        handle.write(line)
                        if self._fsync:
                            handle.flush()
                            os.fsync(handle.fileno())
                except OSError as exc:
                    raise AuditError(f"cannot append audit record: {exc}") from exc

            self._last_digest = digest
            self._records += 1
            return digest

    # ------------------------------------------------------------------- reads
    def read(self) -> list[dict[str, object]]:
        if self._path is None:
            raise AuditError("in-memory audit log has no file to read")
        entries: list[dict[str, object]] = []
        with self._path.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line:
                    entries.append(json.loads(line))
        return entries

    def verify(self) -> ChainStatus:
        """Recompute the chain and report the first divergence."""
        if self._path is None or not self._path.exists():
            return ChainStatus(valid=True, records=0, detail="empty")
        expected_previous = GENESIS
        count = 0
        try:
            with self._path.open("r", encoding="utf-8") as handle:
                for index, line in enumerate(handle):
                    line = line.strip()
                    if not line:
                        continue
                    entry = json.loads(line)
                    payload_json = json.dumps(
                        entry["payload"], sort_keys=True, separators=(",", ":")
                    )
                    if entry.get("previous") != expected_previous:
                        return ChainStatus(
                            valid=False,
                            records=count,
                            first_bad_index=index,
                            detail="previous digest does not link to the prior record",
                        )
                    if self._digest(expected_previous, payload_json) != entry.get("digest"):
                        return ChainStatus(
                            valid=False,
                            records=count,
                            first_bad_index=index,
                            detail="record digest does not match its content",
                        )
                    expected_previous = entry["digest"]
                    count += 1
        except (OSError, json.JSONDecodeError, KeyError) as exc:
            return ChainStatus(valid=False, records=count, detail=str(exc))
        return ChainStatus(valid=True, records=count, detail="chain intact")

    def __iter__(self) -> Iterator[dict[str, object]]:
        return iter(self.read() if self._path else [])

    @property
    def count(self) -> int:
        return self._records

    @property
    def head(self) -> str:
        return self._last_digest


__all__ = ["AuditEvent", "AuditLog", "ChainStatus", "GENESIS"]
