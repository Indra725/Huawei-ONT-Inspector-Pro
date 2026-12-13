"""Error hierarchy for the zero-trust module. Every failure is fail-closed."""

from __future__ import annotations


class SecurityError(Exception):
    """Base class for all zero-trust failures."""


class ValidationError(SecurityError, ValueError):
    """Input failed validation (e.g. a wildcard capability)."""


class AuthenticationError(SecurityError):
    """Identity could not be established."""


class AuthorizationError(SecurityError):
    """An authenticated principal was denied by policy."""


class TokenError(SecurityError):
    """Token malformed, forged, expired, replayed, or for another audience."""


class RepositoryError(SecurityError):
    """Persistence layer failure."""


class AuditError(SecurityError):
    """Audit log failure."""


__all__ = [
    "AuditError",
    "AuthenticationError",
    "AuthorizationError",
    "RepositoryError",
    "SecurityError",
    "TokenError",
    "ValidationError",
]
