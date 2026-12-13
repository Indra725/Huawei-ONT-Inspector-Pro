"""Local identity: Argon2id credential hashing with a scrypt fallback.

The algorithm is chosen only from an allowlist of encoded prefixes
(``$argon2id$`` / ``$scrypt$``); an unknown prefix never verifies.
Argon2id parameters follow OWASP: m=19456 KiB, t=2, p=1. The scrypt
fallback uses n=2^15, r=8, p=1. Plaintext is held only in Secret objects
and never logged or stored.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import time
import uuid
from dataclasses import dataclass, field

from ..security import Secret
from .errors import AuthenticationError, ValidationError
from .repository import UserRecord, UserRepository
from .tokens import validate_capability

try:  # argon2-cffi is a declared dependency; absence degrades to scrypt.
    from argon2 import PasswordHasher as _Argon2Hasher
    from argon2.exceptions import VerificationError as _Argon2VerifyError
except Exception:  # noqa: BLE001
    _Argon2Hasher = None  # type: ignore[assignment]
    _Argon2VerifyError = Exception  # type: ignore[assignment,misc]

_ARGON2_PREFIX = "$argon2id$"
_SCRYPT_PREFIX = "$scrypt$"
_ALLOWED_PREFIXES = (_ARGON2_PREFIX, _SCRYPT_PREFIX)


class HashedCredential(str):
    """Encoded credential hash. A str so the repository stores it directly."""

    @property
    def algorithm(self) -> str:
        if self.startswith(_ARGON2_PREFIX):
            return "argon2id"
        if self.startswith(_SCRYPT_PREFIX):
            return "scrypt"
        return "unknown"


class CredentialHasher:
    def __init__(
        self,
        *,
        n: int = 2**15,
        r: int = 8,
        p: int = 1,
        memory_cost: int = 19456,
        time_cost: int = 2,
        parallelism: int = 1,
        prefer_argon2: bool = True,
    ) -> None:
        self._n, self._r, self._p = n, r, p
        self._argon2 = None
        if prefer_argon2 and _Argon2Hasher is not None:
            self._argon2 = _Argon2Hasher(
                memory_cost=memory_cost,
                time_cost=time_cost,
                parallelism=parallelism,
            )

    @property
    def algorithm(self) -> str:
        return "argon2id" if self._argon2 is not None else "scrypt"

    def hash(self, plaintext: Secret | str) -> HashedCredential:
        value = plaintext.reveal() if isinstance(plaintext, Secret) else plaintext
        if not value:
            raise ValidationError("credential must not be empty")
        if self._argon2 is not None:
            return HashedCredential(self._argon2.hash(value))
        salt = os.urandom(16)
        derived = hashlib.scrypt(
            value.encode("utf-8"), salt=salt, n=self._n, r=self._r, p=self._p,
            dklen=32, maxmem=0,
        )
        return HashedCredential(
            f"{_SCRYPT_PREFIX}n={self._n},r={self._r},p={self._p}$"
            f"{base64.b64encode(salt).decode('ascii')}$"
            f"{base64.b64encode(derived).decode('ascii')}"
        )

    def verify(self, encoded: str, plaintext: Secret | str) -> bool:
        value = plaintext.reveal() if isinstance(plaintext, Secret) else plaintext
        if not isinstance(encoded, str) or not encoded.startswith(_ALLOWED_PREFIXES):
            return False  # allowlist only; unknown algorithm never verifies
        if encoded.startswith(_ARGON2_PREFIX):
            if self._argon2 is None:
                return False
            try:
                return bool(self._argon2.verify(encoded, value))
            except Exception:  # noqa: BLE001 - any argon2 failure is a no
                return False
        try:
            _, _, params, salt_b64, hash_b64 = encoded.split("$", 4)
            parsed = dict(part.split("=", 1) for part in params.split(","))
            n, r, p = int(parsed["n"]), int(parsed["r"]), int(parsed["p"])
            if n <= 1 or n & (n - 1) or n > 2**20 or r <= 0 or p <= 0:
                return False
            salt = base64.b64decode(salt_b64)
            expected = base64.b64decode(hash_b64)
            derived = hashlib.scrypt(
                value.encode("utf-8"), salt=salt, n=n, r=r, p=p,
                dklen=len(expected), maxmem=0,
            )
        except Exception:  # noqa: BLE001
            return False
        return hmac.compare_digest(derived, expected)

    def needs_rehash(self, encoded: str) -> bool:
        if not isinstance(encoded, str):
            return True
        if self._argon2 is not None:
            return not encoded.startswith(_ARGON2_PREFIX)
        return not encoded.startswith(f"{_SCRYPT_PREFIX}n={self._n},")


@dataclass(frozen=True)
class Principal:
    subject: str
    session_id: str = ""
    capabilities: tuple[str, ...] = ()
    amr: tuple[str, ...] = ("local",)
    token_version: int = 1
    expires_at: float = 0.0

    def __post_init__(self) -> None:
        for capability in self.capabilities:
            validate_capability(capability)


class LocalIdentityProvider:
    """Registers and authenticates local accounts against a UserRepository.

    Capabilities are granted at registration / provider construction and
    kept in memory; the repository schema deliberately stores no
    capability or plaintext field.
    """

    def __init__(
        self,
        repository: UserRepository,
        hasher: CredentialHasher | None = None,
        *,
        capabilities: tuple[str, ...] = (),
        max_failures: int = 5,
        lockout_seconds: float = 300.0,
        session_seconds: int = 900,
    ) -> None:
        self._repository = repository
        self.hasher = hasher if hasher is not None else CredentialHasher()
        self._default_capabilities = tuple(
            validate_capability(c) for c in capabilities
        )
        self._capabilities: dict[str, tuple[str, ...]] = {}
        self._max_failures = max_failures
        self._lockout_seconds = lockout_seconds
        self._session_seconds = session_seconds
        self._dummy = self.hasher.hash(Secret(uuid.uuid4().hex))

    def register(
        self,
        subject: str,
        plaintext: Secret,
        *,
        capabilities: tuple[str, ...] | None = None,
    ) -> UserRecord:
        if not subject or not subject.strip():
            raise ValidationError("subject must not be empty")
        granted = (
            self._default_capabilities
            if capabilities is None
            else tuple(validate_capability(c) for c in capabilities)
        )
        record = UserRecord(
            subject=subject, credential=str(self.hasher.hash(plaintext))
        )
        self._repository.upsert(record)
        self._capabilities[subject] = granted
        stored = self._repository.get(subject)
        return stored if stored is not None else record

    def authenticate(self, subject: str, plaintext: Secret) -> Principal:
        record = self._repository.get(subject)
        if record is None:
            # Spend the same hashing time as a real verify; no user oracle.
            self.hasher.verify(str(self._dummy), plaintext)
            raise AuthenticationError("invalid credentials")
        if record.disabled:
            raise AuthenticationError("account disabled")
        if record.is_locked:
            raise AuthenticationError("account locked")
        if not self.hasher.verify(record.credential, plaintext):
            failures = record.failed_attempts + 1
            locked_until = (
                time.time() + self._lockout_seconds
                if failures >= self._max_failures
                else record.locked_until
            )
            self._repository.record_failure(subject, locked_until)
            raise AuthenticationError("invalid credentials")
        self._repository.clear_failures(subject)
        return Principal(
            subject=subject,
            session_id=uuid.uuid4().hex,
            capabilities=self._capabilities.get(
                subject, self._default_capabilities
            ),
            amr=("local",),
            token_version=record.token_version,
            expires_at=time.time() + self._session_seconds,
        )


__all__ = [
    "CredentialHasher",
    "HashedCredential",
    "LocalIdentityProvider",
    "Principal",
]
