"""Local backup manager with integrity manifests.

Guarantees:
  * The device copy is never modified: backups are local artefacts only.
  * Restore never overwrites an existing file and never writes to a device; it
    stages a verified copy for an authorized vendor procedure.
  * Every stored payload is verified against a SHA-256 manifest before use.
  * Identifiers are validated and every path is resolved inside the backup root,
    so a crafted identifier cannot escape the storage directory.
  * History deletion requires an explicit confirmation token and only removes
    directories that live directly under the managed root.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .logging_setup import app_data_dir
from .security import ValidationError, secrets_equal

ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
LABEL_RE = re.compile(r"^[A-Za-z0-9 _.\-()]{1,64}$")
CONFIRM_TOKEN = "DELETE-ALL-BACKUPS"
MANIFEST_NAME = "manifest.json"
PAYLOAD_NAME = "config.bin"
MANIFEST_SCHEMA = 1


@dataclass
class BackupRecord:
    """A single stored backup."""

    backup_id: str
    label: str
    created_at: float
    size_bytes: int
    sha256: str
    device: dict[str, object] = field(default_factory=dict)
    operator: str = "local-operator"
    note: str = ""
    app_version: str = __version__
    verified: bool | None = None

    @property
    def created_at_text(self) -> str:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.created_at))

    def to_dict(self) -> dict[str, object]:
        return {
            "backup_id": self.backup_id,
            "label": self.label,
            "created_at": self.created_at,
            "created_at_text": self.created_at_text,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "device": dict(self.device),
            "operator": self.operator,
            "note": self.note,
            "app_version": self.app_version,
        }


class BackupError(Exception):
    """Raised for invalid backup operations."""


class BackupManager:
    """Filesystem-backed backup store rooted in the per-user data directory."""

    def __init__(self, root: str | os.PathLike[str] | None = None) -> None:
        self._root = Path(root) if root is not None else app_data_dir() / "backups"
        self._root.mkdir(parents=True, exist_ok=True)
        self._root = self._root.resolve()

    @property
    def root(self) -> Path:
        return self._root

    # ------------------------------------------------------------- internals
    def _resolve_child(self, name: str) -> Path:
        """Resolve a child path, refusing any escape from the managed root."""
        if not ID_RE.match(name):
            raise BackupError("invalid backup identifier")
        candidate = (self._root / name).resolve()
        if candidate.parent != self._root:
            raise BackupError("path escapes the managed backup directory")
        return candidate

    @staticmethod
    def _atomic_write(path: Path, payload: bytes) -> None:
        temp = path.with_name(path.name + ".tmp")
        with temp.open("wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)

    def _read_manifest(self, directory: Path) -> dict[str, object]:
        manifest_path = directory / MANIFEST_NAME
        if not manifest_path.is_file():
            raise BackupError("manifest missing for backup")
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            raise BackupError(f"manifest is unreadable: {exc}") from exc
        if not isinstance(data, dict):
            raise BackupError("manifest is malformed")
        return data

    def _record_from(self, directory: Path) -> BackupRecord:
        data = self._read_manifest(directory)
        return BackupRecord(
            backup_id=str(data.get("backup_id", directory.name)),
            label=str(data.get("label", "unnamed")),
            created_at=float(data.get("created_at", 0.0)),
            size_bytes=int(data.get("size_bytes", 0)),
            sha256=str(data.get("sha256", "")),
            device=dict(data.get("device", {}) or {}),
            operator=str(data.get("operator", "local-operator")),
            note=str(data.get("note", "")),
            app_version=str(data.get("app_version", "unknown")),
        )

    # ---------------------------------------------------------------- create
    def create(
        self,
        payload: bytes,
        *,
        label: str = "config",
        device: dict[str, object] | None = None,
        operator: str = "local-operator",
        note: str = "",
    ) -> BackupRecord:
        """Store a payload with a SHA-256 manifest. Never overwrites a backup."""
        if not isinstance(payload, (bytes, bytearray)) or not payload:
            raise BackupError("backup payload is empty")
        if not LABEL_RE.match(label or ""):
            raise BackupError("label contains unsupported characters")

        digest = hashlib.sha256(bytes(payload)).hexdigest()
        stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime())
        backup_id = f"{stamp}-{digest[:8]}"
        suffix = 0
        while (self._root / backup_id).exists():
            suffix += 1
            backup_id = f"{stamp}-{digest[:8]}-{suffix}"
            if suffix > 99:
                raise BackupError("cannot allocate a unique backup identifier")

        directory = self._resolve_child(backup_id)
        directory.mkdir(parents=True, exist_ok=False)
        record = BackupRecord(
            backup_id=backup_id,
            label=label,
            created_at=time.time(),
            size_bytes=len(payload),
            sha256=digest,
            device=dict(device or {}),
            operator=operator,
            note=note[:500],
        )

        self._atomic_write(directory / PAYLOAD_NAME, bytes(payload))
        manifest = {
            "schema": MANIFEST_SCHEMA,
            "backup_id": record.backup_id,
            "label": record.label,
            "created_at": record.created_at,
            "size_bytes": record.size_bytes,
            "sha256": record.sha256,
            "device": record.device,
            "operator": record.operator,
            "note": record.note,
            "app_version": record.app_version,
        }
        self._atomic_write(
            directory / MANIFEST_NAME,
            json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8"),
        )
        return record

    # ----------------------------------------------------------------- read
    def history(self) -> list[BackupRecord]:
        """Return all valid backups, newest first, skipping corrupt directories."""
        records: list[BackupRecord] = []
        for entry in sorted(self._root.iterdir()):
            if not entry.is_dir() or entry.is_symlink():
                continue
            try:
                records.append(self._record_from(entry))
            except BackupError:
                continue
        records.sort(key=lambda record: record.created_at, reverse=True)
        return records

    def verify(self, backup_id: str) -> tuple[bool, str]:
        """Recompute the payload digest and compare it with the manifest."""
        directory = self._resolve_child(backup_id)
        if not directory.is_dir():
            return False, "backup not found"
        try:
            record = self._record_from(directory)
        except BackupError as exc:
            return False, str(exc)
        payload_path = directory / PAYLOAD_NAME
        if not payload_path.is_file():
            return False, "payload file missing"
        actual = hashlib.sha256(payload_path.read_bytes()).hexdigest()
        if secrets_equal(actual, record.sha256):
            return True, f"integrity verified ({actual[:16]}...)"
        return False, "digest mismatch: backup is corrupted or was modified"

    def read_payload(self, backup_id: str) -> bytes:
        """Return a payload after verifying its integrity."""
        ok, message = self.verify(backup_id)
        if not ok:
            raise BackupError(f"refusing to read unverified backup: {message}")
        return (self._resolve_child(backup_id) / PAYLOAD_NAME).read_bytes()

    def stage_restore(self, backup_id: str, destination: str | os.PathLike[str]) -> Path:
        """Write a verified copy for an authorized vendor restore procedure.

        The destination is never overwritten and no device is contacted.
        """
        ok, message = self.verify(backup_id)
        if not ok:
            raise BackupError(f"cannot stage restore: {message}")
        dest = Path(destination)
        if dest.exists():
            raise BackupError("destination already exists; refusing to overwrite")
        payload = self.read_payload(backup_id)
        dest.parent.mkdir(parents=True, exist_ok=True)
        self._atomic_write(dest, payload)
        return dest

    def export_index(self, destination: str | os.PathLike[str]) -> Path:
        """Export the backup history (no payload contents) as JSON."""
        dest = Path(destination)
        index = {
            "schema": MANIFEST_SCHEMA,
            "generated_at": time.time(),
            "app_version": __version__,
            "root": str(self._root),
            "count": len(self.history()),
            "backups": [record.to_dict() for record in self.history()],
        }
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(index, indent=2), encoding="utf-8")
        return dest

    # --------------------------------------------------------------- delete
    def clear_history(self, confirm_token: str) -> int:
        """Delete every managed backup directory after explicit confirmation."""
        if confirm_token != CONFIRM_TOKEN:
            raise BackupError("confirmation token does not match; nothing was deleted")
        removed = 0
        for entry in list(self._root.iterdir()):
            if entry.is_symlink() or not entry.is_dir():
                continue
            if entry.resolve().parent != self._root:
                continue
            shutil.rmtree(entry)
            removed += 1
        return removed


__all__ = ["BackupManager", "BackupRecord", "BackupError", "CONFIRM_TOKEN", "MANIFEST_SCHEMA"]
