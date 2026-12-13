"""OIDC adapter interface.

This is a seam, not an implementation. It defines the shape an external identity
provider must satisfy so a future deployment can add OIDC without touching the
policy engine, the service facade, or the GUI.

Nothing here performs network I/O or token parsing. Wiring a real provider means
supplying an object that satisfies OidcAdapter and mapping its groups to
capabilities with map_external_identity.

Fail-closed rule: an unregistered issuer is rejected. There is no "default
provider" and no fallback to local credentials when the adapter raises, because
a failed external check must not become a successful local one.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from .errors import AuthenticationError
from .identity import Principal
from .tokens import validate_capability

# Group name -> capability list. Exact match only; no prefix or glob support,
# because a glob rule silently grants more than the operator read.
GroupCapabilityMap = dict[str, tuple[str, ...]]


@dataclass(frozen=True)
class ExternalIdentity:
    """What an adapter returns after it has verified a token with its issuer.

    The adapter is responsible for signature verification against the issuer's
    published keys. This module trusts the adapter's verdict and does not
    re-verify, which is why the adapter boundary must be narrow and audited.
    """

    issuer: str
    subject: str
    audience: str
    claims: dict[str, object] = field(default_factory=dict)
    groups: tuple[str, ...] = ()
    expires_at: float = 0.0


@runtime_checkable
class OidcAdapter(Protocol):
    """Contract for an external identity provider."""

    @property
    def issuer(self) -> str: ...

    def verify(self, raw_token: str) -> ExternalIdentity: ...


def map_external_identity(
    identity: ExternalIdentity,
    mapping: GroupCapabilityMap,
    *,
    allowed_issuers: frozenset[str],
    expected_audience: str,
) -> Principal:
    """Convert a verified external identity into a Principal.

    Raises AuthenticationError when the issuer is unknown, the audience does not
    match, or no group yields a capability. All three are denials; none of them
    produce a partially-privileged principal.
    """
    if identity.issuer not in allowed_issuers:
        raise AuthenticationError(f"issuer {identity.issuer!r} is not trusted")
    if identity.audience != expected_audience:
        raise AuthenticationError("audience does not match this application")
    if not identity.subject:
        raise AuthenticationError("external identity has no subject")

    capabilities: list[str] = []
    for group in identity.groups:
        for capability in mapping.get(group, ()):
            # validate_capability rejects wildcards, so a misconfigured group
            # cannot quietly grant everything.
            if validate_capability(capability) not in capabilities:
                capabilities.append(validate_capability(capability))

    if not capabilities:
        raise AuthenticationError(
            "no capability granted: the identity is in no mapped group"
        )

    return Principal(
        subject=f"oidc:{identity.subject}",
        session_id="",
        capabilities=tuple(sorted(capabilities)),
        amr=("oidc",),
        token_version=1,
        expires_at=identity.expires_at,
    )


__all__ = [
    "ExternalIdentity",
    "GroupCapabilityMap",
    "OidcAdapter",
    "map_external_identity",
]
