"""Credential storage backed by the operating system facility.

The ONT Telnet credential is a secret the operator must enter to reach a
device. It must never land in SQLite, a config file, or the audit log. This
module is the only place allowed to hold it, and it delegates to the OS:

    Windows   Credential Manager, via the `keyring` package backend
    macOS     Keychain
    Linux     Secret Service / KWallet

Fail-closed rule: if no OS backend is available, the store degrades to
memory-only and *reports that fact* through StorageTier. It does not silently
write a plaintext file, because that would satisfy the call signature while
breaking the requirement it exists to meet. Callers can inspect `tier` and
refuse to persist across restarts if that matters to them.

Invariants:

  S1. A value written with tier OS is recoverable after the process restarts; a
      value written with tier MEMORY is not.
  S2. No value is ever returned by repr() or written to a log.
  S3. Failure to reach the backend raises when the caller asked for OS storage
      explicitly, rather than downgrading silently.
"""

from __future__ import annotations

import enum
import threading
from typing import Final

from ..security import Secret
from .errors import SecurityError

SERVICE_NAME: Final[str] = "net.daffiyanet.ontinspector"
ONT_CREDENTIAL_KEY: Final[str] = "ont.telnet.credential"


class StorageTier(enum.Enum):
    """Where a credential actually lives."""

    OS = "os"
    MEMORY = "memory"

    @property
    def survives_restart(self) -> bool:
        return self is StorageTier.OS


class CredentialStoreError(SecurityError):
    """The credential store could not satisfy the request."""


def _load_keyring():
    """Import keyring lazily so the module works without the dependency."""
    try:
        import keyring  # type: ignore[import-not-found]
        from keyring.backends.fail import Keyring as FailKeyring

        backend = keyring.get_keyring()
        if isinstance(backend, FailKeyring):
            return None
        return keyring
    except Exception:  # noqa: BLE001 - any import or backend failure means "none"
        return None


class OntCredentialStore:
    """Stores the ONT Telnet credential in the OS facility when possible."""

    def __init__(self, *, service: str = SERVICE_NAME, prefer_os: bool = True) -> None:
        self._service = service
        self._lock = threading.RLock()
        self._memory: dict[str, Secret] = {}
        self._keyring = _load_keyring() if prefer_os else None
        self._tier = StorageTier.OS if self._keyring else StorageTier.MEMORY

    @property
    def tier(self) -> StorageTier:
        return self._tier

    @property
    def backend_available(self) -> bool:
        return self._keyring is not None

    def _account(self, subject: str) -> str:
        return f"{subject}/{ONT_CREDENTIAL_KEY}"

    # ------------------------------------------------------------------ writes
    def put(self, subject: str, secret: Secret, *, require_os: bool = False) -> StorageTier:
        """Store the credential, returning the tier actually used."""
        if not subject:
            raise CredentialStoreError("subject is required")
        if not isinstance(secret, Secret) or not secret:
            raise CredentialStoreError("a non-empty Secret is required")

        with self._lock:
            if self._keyring is not None:
                try:
                    self._keyring.set_password(
                        self._service, self._account(subject), secret.reveal()
                    )
                    self._memory[subject] = secret
                    self._tier = StorageTier.OS
                    return StorageTier.OS
                except Exception as exc:  # noqa: BLE001
                    if require_os:
                        raise CredentialStoreError(
                            f"OS credential store rejected the write: {exc}"
                        ) from exc

            if require_os:
                raise CredentialStoreError(
                    "no OS credential backend is available; refusing to store in memory"
                )

            self._memory[subject] = secret
            self._tier = StorageTier.MEMORY
            return StorageTier.MEMORY

    def get(self, subject: str) -> Secret | None:
        """Return the credential, or None when none is stored."""
        with self._lock:
            if self._keyring is not None:
                try:
                    value = self._keyring.get_password(self._service, self._account(subject))
                except Exception:  # noqa: BLE001 - fall back to memory copy
                    value = None
                if value:
                    return Secret(value)
            return self._memory.get(subject)

    def delete(self, subject: str) -> bool:
        with self._lock:
            existed = subject in self._memory
            self._memory.pop(subject, None)
            if self._keyring is not None:
                try:
                    self._keyring.delete_password(self._service, self._account(subject))
                    existed = True
                except Exception:  # noqa: BLE001 - absence is not an error
                    pass
            return existed

    def clear_memory(self) -> None:
        """Drop in-memory copies without touching the OS store."""
        with self._lock:
            for secret in self._memory.values():
                secret.wipe()
            self._memory.clear()

    def describe(self) -> dict[str, object]:
        """Status for the settings screen. Never includes a value."""
        return {
            "tier": self._tier.value,
            "survives_restart": self._tier.survives_restart,
            "backend_available": self.backend_available,
            "service": self._service,
            "cached_subjects": len(self._memory),
        }


__all__ = [
    "CredentialStoreError",
    "ONT_CREDENTIAL_KEY",
    "OntCredentialStore",
    "SERVICE_NAME",
    "StorageTier",
]
