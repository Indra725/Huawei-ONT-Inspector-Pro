"""Facade that wires authentication, authorization, audit and storage together.

Ordering rule, and the reason this module exists at all:

    authenticate()  establishes who the caller is. It is NOT policy-gated,
                    because there is no principal yet and a policy check with no
                    principal would deny the very action that creates one.
    authorize()     gates everything afterwards. It is deny-by-default.

Every method below either takes an explicit Principal or is one of the two
bootstrap entry points (authenticate, authenticate_external). Nothing reads
ambient state, so a GUI thread cannot accidentally act with a stale identity.

Invariants:

  V1. A session is re-verified on every authorize() call: signature, expiry,
      subject credential version, and disabled flag. Revocation is immediate.
  V2. authorize() denies on any exception. A policy engine crash is a deny.
  V3. The audit record is written for both outcomes, so denials are visible.
  V4. No method reads a private attribute of the repository.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path

from ..security import Secret
from .audit import AuditLog
from .errors import AuthenticationError, AuthorizationError, SecurityError
from .identity import CredentialHasher, LocalIdentityProvider, Principal
from .oidc import ExternalIdentity, GroupCapabilityMap, map_external_identity
from .policy import Decision, PolicyEngine, PolicyRequest, Resource
from .repository import UserRecord, UserRepository
from .secrets_store import OntCredentialStore, StorageTier
from .tokens import Claims, ReplayCache, TokenError, TokenService


@dataclass
class Session:
    """What the GUI holds after a successful login."""

    principal: Principal
    token: str
    issued_at: float
    expires_at: float
    tier: StorageTier

    @property
    def expired(self) -> bool:
        return time.time() >= self.expires_at

    def remaining_s(self) -> float:
        return max(0.0, self.expires_at - time.time())


class SecurityService:
    """Embeddable entry point used by the GUI, the CLI and the tests."""

    def __init__(
        self,
        *,
        repository: UserRepository,
        identity: LocalIdentityProvider,
        tokens: TokenService,
        policy: PolicyEngine,
        audit: AuditLog,
        credentials: OntCredentialStore | None = None,
        session_seconds: int = 900,
    ) -> None:
        self._repository = repository
        self._identity = identity
        self._tokens = tokens
        self._policy = policy
        self._audit = audit
        self._credentials = credentials
        self._session_seconds = session_seconds

    # ------------------------------------------------------------ bootstrap
    def register_local(
        self, subject: str, plaintext: Secret, *, capabilities: tuple[str, ...] = ()
    ) -> UserRecord:
        """Create a local account. Administrative action, caller must gate it."""
        record = self._identity.register(subject, plaintext)
        self._audit.record(
            "identity.register", subject, True, reason="account created",
            detail={"capabilities": ",".join(capabilities)},
        )
        return record

    def authenticate(self, subject: str, plaintext: Secret) -> Session:
        """Verify a local credential and issue a short-lived token.

        Not policy-gated by design: see the module docstring.
        """
        try:
            principal = self._identity.authenticate(subject, plaintext)
        except AuthenticationError as exc:
            self._audit.record(
                action="auth.authenticate",
                subject=subject,
                allowed=False,
                reason=str(exc),
                resource=f"identity:{subject}",
            )
            raise

        token, claims = self._tokens.issue(principal)
        self._audit.record(
            action="auth.authenticate",
            subject=principal.subject,
            allowed=True,
            reason="credential verified",
            resource=f"identity:{subject}",
            detail={"session": principal.session_id, "amr": ",".join(principal.amr)},
        )
        return Session(
            principal=principal,
            token=token,
            issued_at=claims.issued_at,
            expires_at=claims.expires_at,
            tier=self._credentials.tier if self._credentials else StorageTier.MEMORY,
        )

    def authenticate_external(
        self,
        identity: ExternalIdentity,
        *,
        mapping: GroupCapabilityMap,
        allowed_issuers: frozenset[str],
        expected_audience: str,
    ) -> Session:
        """Bootstrap a session from an already-verified external identity."""
        principal = map_external_identity(
            identity,
            mapping,
            allowed_issuers=allowed_issuers,
            expected_audience=expected_audience,
        )
        token, claims = self._tokens.issue(principal)
        self._audit.record(
            action="auth.external",
            subject=principal.subject,
            allowed=True,
            reason=f"issuer {identity.issuer}",
            detail={"session": principal.session_id},
        )
        return Session(
            principal=principal,
            token=token,
            issued_at=claims.issued_at,
            expires_at=claims.expires_at,
            tier=StorageTier.MEMORY,
        )

    # ---------------------------------------------------------- authorization
    def authorize(
        self,
        session: Session | None,
        action: str,
        resource: Resource | None = None,
        *,
        context: dict[str, object] | None = None,
    ) -> Decision:
        """Deny-by-default gate. Returns a Decision; never raises for a denial."""
        if session is None:
            return self._deny(None, action, resource, "no_session")

        try:
            # Session tokens are re-verified on every authorize(); replay
            # consumption is for one-time tokens, not sessions.
            claims = self._tokens.verify(session.token, consume=False)
        except TokenError as exc:
            return self._deny(session.principal.subject, action, resource, str(exc))
        except Exception as exc:  # noqa: BLE001 - V2: any failure is a deny
            return self._deny(session.principal.subject, action, resource, f"verify_error:{exc}")

        # V1: continuous verification. The token is valid, but the account may
        # have been disabled or its credential rotated since issuance.
        record = self._repository.get(claims.subject)
        if record is None:
            return self._deny(claims.subject, action, resource, "subject_absent")
        if record.disabled:
            return self._deny(claims.subject, action, resource, "subject_disabled")
        if record.token_version != claims.token_version:
            return self._deny(claims.subject, action, resource, "token_version_stale")
        if record.is_locked:
            return self._deny(claims.subject, action, resource, "subject_locked")

        try:
            decision = self._policy.evaluate(
                PolicyRequest(
                    principal=session.principal,
                    action=action,
                    resource=resource,
                    context=dict(context or {}),
                )
            )
        except Exception as exc:  # noqa: BLE001 - V2
            return self._deny(claims.subject, action, resource, f"policy_error:{exc}")

        self._audit.record(
            action=action,
            subject=claims.subject,
            allowed=decision.allowed,
            reason=decision.reason,
            resource="" if resource is None else f"{resource.type}:{resource.id}",
            detail={"rule": decision.rule or "", "session": claims.session_id},
        )
        return decision

    def require(
        self,
        session: Session | None,
        action: str,
        resource: Resource | None = None,
        *,
        context: dict[str, object] | None = None,
    ) -> None:
        """Raise unless authorized. Convenience for call sites that must stop."""
        decision = self.authorize(session, action, resource, context=context)
        if not decision.allowed:
            raise AuthorizationError(decision.reason)

    def _deny(
        self,
        subject: str | None,
        action: str,
        resource: Resource | None,
        reason: str,
    ) -> Decision:
        self._audit.record(
            action=action,
            subject=subject,
            allowed=False,
            reason=reason,
            resource="" if resource is None else f"{resource.type}:{resource.id}",
        )
        return Decision(False, reason, None)

    # ------------------------------------------------------------- revocation
    def revoke_sessions(self, subject: str) -> int:
        """Invalidate every session for a subject by bumping its version."""
        version = self._repository.bump_token_version(subject)
        self._audit.record(
            "session.revoke_all", subject, True,
            reason="credential version bumped", detail={"version": str(version)},
        )
        return version

    def change_credential(self, subject: str, plaintext: Secret) -> None:
        """Replace a credential and revoke outstanding sessions atomically."""
        record = self._repository.get(subject)
        if record is None:
            raise AuthenticationError(f"no such subject {subject!r}")
        encoded = self._identity.hasher.hash(plaintext)
        # V4: repository API, not a private connection attribute.
        self._repository.set_credential(subject, encoded)
        self._audit.record(
            "identity.credential_change", subject, True,
            reason="credential replaced; sessions revoked",
        )

    # -------------------------------------------------------------- ONT secret
    def store_ont_credential(
        self, subject: str, secret: Secret, *, require_os: bool = True
    ) -> StorageTier:
        """Persist the ONT Telnet credential in the OS store, never in SQLite."""
        if self._credentials is None:
            raise SecurityError("no credential store is configured")
        tier = self._credentials.put(subject, secret, require_os=require_os)
        self._audit.record(
            "credential.ont_store", subject, True,
            reason=f"stored with tier {tier.value}",
            detail={"tier": tier.value, "survives_restart": str(tier.survives_restart)},
        )
        return tier

    def load_ont_credential(self, subject: str) -> Secret | None:
        if self._credentials is None:
            return None
        return self._credentials.get(subject)

    # ------------------------------------------------------------------ status
    def audit_status(self):
        return self._audit.verify()

    def describe(self) -> dict[str, object]:
        """Settings screen payload. Contains no secret material."""
        return {
            "session_seconds": self._session_seconds,
            "audit_records": self._audit.count,
            "audit_head": self._audit.head[:16],
            "credential_store": (
                self._credentials.describe() if self._credentials else None
            ),
        }


__all__ = ["SecurityService", "Session"]
