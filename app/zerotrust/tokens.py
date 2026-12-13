"""Stateless capability tokens, HMAC-SHA256 signed.

Format: ``v1.<kid>.<payload>.<signature>`` (base64url, no padding).
There is deliberately no algorithm field (Z3): the algorithm is fixed in
crypto.py and the kid is resolved against the server-side keyring only.

Z5: a replay identifier is recorded only after the signature and every
claim have passed, so an unauthenticated peer cannot poison the cache.
Z6: capability strings are exactly ``segment:segment:segment``, lowercase
alphanumeric/underscore/hyphen, no wildcard, no ``all``/``any`` segment.
"""

from __future__ import annotations

import base64
import json
import re
import threading
import time
import uuid
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .crypto import Keyring, KeyringError
from .errors import TokenError, ValidationError

if TYPE_CHECKING:
    from .identity import Principal

_SEGMENT = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
_FORBIDDEN_SEGMENTS = {"all", "any", "*"}


def validate_capability(capability: str) -> str:
    """Return the capability unchanged, or raise ValidationError (Z6)."""
    if not isinstance(capability, str) or capability != capability.strip():
        raise ValidationError(f"malformed capability {capability!r}")
    parts = capability.split(":")
    if len(parts) != 3:
        raise ValidationError(
            f"capability must have exactly three segments: {capability!r}"
        )
    for part in parts:
        if part in _FORBIDDEN_SEGMENTS or "*" in part:
            raise ValidationError(f"wildcard capability rejected: {capability!r}")
        if not _SEGMENT.match(part):
            raise ValidationError(f"malformed capability segment {part!r}")
    return capability


@dataclass(frozen=True)
class Claims:
    subject: str
    session_id: str
    capabilities: tuple[str, ...]
    amr: tuple[str, ...]
    token_version: int
    issued_at: float
    expires_at: float
    issuer: str
    audience: str
    jti: str


class ReplayCache:
    """One-time-use registry: jti -> expiry. Pruned lazily."""

    def __init__(self) -> None:
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def check_and_record(self, jti: str, expires_at: float) -> bool:
        """True if this jti is fresh (and now recorded); False on replay."""
        now = time.time()
        with self._lock:
            expired = [k for k, exp in self._seen.items() if exp <= now]
            for key in expired:
                del self._seen[key]
            if jti in self._seen:
                return False
            self._seen[jti] = expires_at
            return True

    def __len__(self) -> int:
        with self._lock:
            return len(self._seen)


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


class TokenService:
    def __init__(
        self,
        keyring: Keyring,
        replay_cache: ReplayCache | None = None,
        *,
        audience: str,
        issuer: str,
        default_lifetime_s: int = 900,
    ) -> None:
        self._keyring = keyring
        self._replay = replay_cache if replay_cache is not None else ReplayCache()
        self._audience = audience
        self._issuer = issuer
        self._default_lifetime_s = default_lifetime_s

    def issue(
        self, principal: "Principal", *, lifetime_s: int | None = None
    ) -> tuple[str, Claims]:
        now = time.time()
        lifetime = self._default_lifetime_s if lifetime_s is None else lifetime_s
        claims = Claims(
            subject=principal.subject,
            session_id=principal.session_id or uuid.uuid4().hex,
            capabilities=tuple(validate_capability(c) for c in principal.capabilities),
            amr=tuple(principal.amr),
            token_version=int(principal.token_version),
            issued_at=now,
            expires_at=now + lifetime,
            issuer=self._issuer,
            audience=self._audience,
            jti=uuid.uuid4().hex,
        )
        payload = {
            "sub": claims.subject,
            "sid": claims.session_id,
            "cap": list(claims.capabilities),
            "amr": list(claims.amr),
            "ver": claims.token_version,
            "iat": claims.issued_at,
            "exp": claims.expires_at,
            "iss": claims.issuer,
            "aud": claims.audience,
            "jti": claims.jti,
        }
        body = _b64encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        kid = self._keyring.active_kid
        signing_input = f"v1.{kid}.{body}".encode("ascii")
        signature = _b64encode(self._keyring.active().sign(signing_input))
        return f"v1.{kid}.{body}.{signature}", claims

    def verify(self, token: str, *, consume: bool = True) -> Claims:
        """Verify signature and every claim; record replay last (Z5).

        ``consume=False`` is for session tokens re-verified on every
        authorize() call; one-time tokens keep the default.
        """
        if not isinstance(token, str) or not token:
            raise TokenError("empty token")
        parts = token.split(".")
        if len(parts) != 4 or parts[0] != "v1":
            raise TokenError("malformed token")
        _, kid, body, signature_text = parts
        try:
            key = self._keyring.get(kid)
        except KeyringError as exc:
            raise TokenError(str(exc)) from exc
        try:
            signature = _b64decode(signature_text)
        except Exception as exc:  # noqa: BLE001
            raise TokenError("malformed signature") from exc
        if not key.verify(f"v1.{kid}.{body}".encode("ascii"), signature):
            raise TokenError("signature verification failed")
        try:
            payload = json.loads(_b64decode(body).decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise TokenError("malformed payload") from exc
        if not isinstance(payload, dict):
            raise TokenError("malformed payload")

        try:
            claims = Claims(
                subject=str(payload["sub"]),
                session_id=str(payload["sid"]),
                capabilities=tuple(str(c) for c in payload["cap"]),
                amr=tuple(str(a) for a in payload["amr"]),
                token_version=int(payload["ver"]),
                issued_at=float(payload["iat"]),
                expires_at=float(payload["exp"]),
                issuer=str(payload["iss"]),
                audience=str(payload["aud"]),
                jti=str(payload["jti"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise TokenError("missing or invalid claim") from exc

        if claims.issuer != self._issuer:
            raise TokenError("issuer mismatch")
        if claims.audience != self._audience:
            raise TokenError("audience mismatch")
        if not claims.subject or not claims.jti:
            raise TokenError("missing subject or token id")
        if time.time() >= claims.expires_at:
            raise TokenError("token expired")
        for capability in claims.capabilities:
            try:
                validate_capability(capability)
            except ValidationError as exc:
                raise TokenError(str(exc)) from exc

        # Z5: only now, after signature + all claims passed, touch replay.
        if consume and not self._replay.check_and_record(
            claims.jti, claims.expires_at
        ):
            raise TokenError("token replay detected")
        return claims


__all__ = [
    "Claims",
    "ReplayCache",
    "TokenError",
    "TokenService",
    "validate_capability",
]
