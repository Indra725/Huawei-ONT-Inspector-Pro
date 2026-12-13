"""HMAC signing keys. The key id is resolved server-side only (Z3).

Tokens carry no algorithm field; the algorithm is fixed here, in code, so
algorithm confusion is structurally impossible.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from ..security import Secret
from .errors import SecurityError

_MIN_KEY_BYTES = 16


class KeyringError(SecurityError):
    """Unknown key id or unusable key material."""


@dataclass(frozen=True)
class SigningKey:
    kid: str
    secret: Secret

    def key_bytes(self) -> bytes:
        raw = self.secret.reveal().encode("utf-8")
        if len(raw) < _MIN_KEY_BYTES:
            raise KeyringError(f"signing key {self.kid!r} is too short")
        return raw

    def sign(self, data: bytes) -> bytes:
        return hmac.new(self.key_bytes(), data, hashlib.sha256).digest()

    def verify(self, data: bytes, signature: bytes) -> bool:
        return hmac.compare_digest(self.sign(data), signature)


class Keyring:
    """kid -> SigningKey, with one active key used for new tokens."""

    def __init__(
        self,
        keys: dict[str, Secret | SigningKey],
        *,
        active_kid: str,
    ) -> None:
        if not keys:
            raise KeyringError("keyring must contain at least one key")
        self._keys: dict[str, SigningKey] = {}
        for kid, value in keys.items():
            key = value if isinstance(value, SigningKey) else SigningKey(kid, value)
            if key.kid != kid:
                raise KeyringError(f"key id mismatch: {kid!r} vs {key.kid!r}")
            key.key_bytes()  # fail fast on weak material
            self._keys[kid] = key
        if active_kid not in self._keys:
            raise KeyringError(f"active key {active_kid!r} is not in the keyring")
        self._active_kid = active_kid

    @property
    def active_kid(self) -> str:
        return self._active_kid

    def active(self) -> SigningKey:
        return self._keys[self._active_kid]

    def get(self, kid: str) -> SigningKey:
        try:
            return self._keys[kid]
        except KeyError:
            raise KeyringError(f"unknown key id {kid!r}") from None

    def sign(self, data: bytes) -> tuple[str, bytes]:
        key = self.active()
        return key.kid, key.sign(data)

    def verify(self, kid: str, data: bytes, signature: bytes) -> bool:
        return self.get(kid).verify(data, signature)


__all__ = ["Keyring", "KeyringError", "SigningKey"]
