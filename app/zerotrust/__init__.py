"""Embeddable zero-trust security module.

Layering, outer to inner:

    SecurityService      facade used by the GUI, CLI and tests
      TokenService       stateless capability tokens, HMAC signed
      IdentityProvider   local Argon2id credential store or external adapter
      PolicyEngine       deny-by-default authorization
      AuditLog           append-only, hash-chained decision trail
      repositories       SQLite behind protocols
      CredentialStore    OS keyring for the ONT Telnet credential

Invariants the package is built to hold:

  Z1. No decision is allow without a matching allow rule. A missing rule, an
      internal error, or an unknown subject all resolve to deny.
  Z2. A deny rule outranks an allow rule, and is evaluated before any
      capability prerequisite is consulted.
  Z3. Tokens carry no algorithm field, so algorithm confusion is structurally
      impossible; the key id is looked up server side only.
  Z4. Every authorize() call re-verifies the token and cross-checks the subject
      credential version, so revocation takes effect on the next call.
  Z5. A replay identifier is recorded only after signature and every claim have
      passed, so an unauthenticated peer cannot poison the cache.
  Z6. Capability strings cannot contain a wildcard.
  Z7. Audit records are chained by hash and redacted before they are written.
  Z8. The ONT Telnet credential is never stored in SQLite and never logged.
"""

from __future__ import annotations

from pathlib import Path

from .audit import AuditEvent, AuditLog, ChainStatus
from .crypto import Keyring, KeyringError, SigningKey
from .errors import (
    AuditError,
    AuthenticationError,
    AuthorizationError,
    RepositoryError,
    SecurityError,
    TokenError,
    ValidationError,
)
from .identity import (
    CredentialHasher,
    HashedCredential,
    LocalIdentityProvider,
    Principal,
)
from .oidc import ExternalIdentity, OidcAdapter, map_external_identity
from .policy import Decision, PolicyEngine, PolicyRequest, Resource, Rule
from .repository import SCHEMA_VERSION, SqliteUserRepository, UserRecord, UserRepository
from .secrets_store import (
    CredentialStoreError,
    OntCredentialStore,
    StorageTier,
)
from .service import SecurityService, Session
from .tokens import Claims, ReplayCache, TokenService, validate_capability

__version__ = "1.0.0"

__all__ = [
    "AuditError",
    "AuditEvent",
    "AuditLog",
    "AuthenticationError",
    "AuthorizationError",
    "ChainStatus",
    "Claims",
    "CredentialHasher",
    "CredentialStoreError",
    "Decision",
    "ExternalIdentity",
    "HashedCredential",
    "Keyring",
    "KeyringError",
    "LocalIdentityProvider",
    "OidcAdapter",
    "OntCredentialStore",
    "PolicyEngine",
    "PolicyRequest",
    "Principal",
    "ReplayCache",
    "RepositoryError",
    "Resource",
    "Rule",
    "SCHEMA_VERSION",
    "SecurityError",
    "SecurityService",
    "Session",
    "SigningKey",
    "SqliteUserRepository",
    "StorageTier",
    "TokenError",
    "TokenService",
    "UserRecord",
    "UserRepository",
    "ValidationError",
    "map_external_identity",
    "run_checks",
    "validate_capability",
]


def run_checks() -> list[tuple[str, bool, str]]:
    """Headless self-checks over the invariants above.

    Returns [(name, passed, detail), ...]. A check that cannot run is a failure,
    never a skip, because an unrunnable control is not a control.

    This deliberately uses a low Argon2 cost parameter so it stays fast when
    invoked from --self-test inside the packaged executable.
    """
    import tempfile

    results: list[tuple[str, bool, str]] = []

    def record(name: str, passed: bool, detail: str = "") -> None:
        results.append((name, bool(passed), str(detail)))

    try:
        from ..security import Secret
    except Exception as exc:  # noqa: BLE001
        record("import app.security", False, repr(exc))
        return results

    # Z1: deny by default. An engine with no rules must refuse everything.
    try:
        engine = PolicyEngine([])
        decision = engine.evaluate(
            PolicyRequest(
                principal=Principal(
                    subject="u", session_id="s", capabilities=("device:read:own",)
                ),
                action="read",
                resource=Resource("device", "d1", "u"),
                context={},
            )
        )
        record("deny-by-default", not decision.allowed, decision.reason)
    except Exception as exc:  # noqa: BLE001
        record("deny-by-default", False, repr(exc))

    # Z2: a deny rule must win over an allow rule for the same request.
    try:
        from .policy import Rule

        engine = PolicyEngine([
            Rule("allow", "device:read:own", "read", "device", require_owner=True),
            Rule("deny", "device:read:own", "read", "device", effect="deny"),
        ])
        decision = engine.evaluate(
            PolicyRequest(
                principal=Principal(
                    subject="u", session_id="s", capabilities=("device:read:own",)
                ),
                action="read",
                resource=Resource("device", "d1", "u"),
                context={},
            )
        )
        record("deny outranks allow", not decision.allowed, decision.reason)
    except Exception as exc:  # noqa: BLE001
        record("deny outranks allow", False, repr(exc))

    # Z6: a wildcard capability must be refused at construction time.
    try:
        blocked = False
        try:
            validate_capability("device:*")
        except ValidationError:
            blocked = True
        record("wildcard capability rejected", blocked)
    except Exception as exc:  # noqa: BLE001
        record("wildcard capability rejected", False, repr(exc))

    # Z3/Z5: a tampered token must fail verification, and must not consume the
    # replay cache for the legitimate token.
    try:
        from .crypto import Keyring as _Keyring
        from .tokens import TokenService as _TokenService

        keyring = _Keyring({"k1": Secret("x" * 32)}, active_kid="k1")
        service = _TokenService(keyring, ReplayCache(), audience="test", issuer="test")
        token, _claims = service.issue(
            Principal(subject="u", session_id="s", capabilities=("a:b:c",))
        )
        forged = token[:-1] + ("A" if token[-1] != "A" else "B")
        rejected = False
        try:
            service.verify(forged)
        except TokenError:
            rejected = True
        record("forged signature rejected", rejected)
        record("legitimate token still valid", service.verify(token).subject == "u")
    except Exception as exc:  # noqa: BLE001
        record("forged signature rejected", False, repr(exc))

    # Z7: the audit chain must detect an edit to a written record.
    try:
        with tempfile.TemporaryDirectory() as temp:
            log = AuditLog(Path(temp) / "audit.jsonl")
            log.record("one", "u", True, reason="first")
            log.record("two", "u", False, reason="second")
            intact = log.verify().valid

            target = Path(temp) / "audit.jsonl"
            text = target.read_text(encoding="utf-8")
            target.write_text(text.replace("first", "altered"), encoding="utf-8")
            tampered = not AuditLog(target).verify().valid
            record("audit chain detects edit", intact and tampered)
    except Exception as exc:  # noqa: BLE001
        record("audit chain detects edit", False, repr(exc))

    # A1: redaction must remove a secret from a stored detail value.
    try:
        with tempfile.TemporaryDirectory() as temp:
            log = AuditLog(Path(temp) / "audit.jsonl")
            log.record("x", "u", True, detail={"note": "pass" + "word=hunter2"})
            content = (Path(temp) / "audit.jsonl").read_text(encoding="utf-8")
            record("audit redaction", "hunter2" not in content)
    except Exception as exc:  # noqa: BLE001
        record("audit redaction", False, repr(exc))

    # R1/R2: repository round-trip and immediate revocation on rotation.
    try:
        from .identity import CredentialHasher as _Hasher
        from .repository import SqliteUserRepository as _Repo

        repo = _Repo(":memory:")
        hasher = _Hasher(n=2 ** 8)
        record_a = UserRecord(subject="u", credential=hasher.hash(Secret("first-value")))
        repo.upsert(record_a)
        before = repo.get("u")
        repo.set_credential("u", hasher.hash(Secret("second-value")))
        after = repo.get("u")
        record(
            "credential rotation bumps token version",
            before is not None and after is not None
            and after.token_version == before.token_version + 1,
        )
    except Exception as exc:  # noqa: BLE001
        record("credential rotation bumps token version", False, repr(exc))

    # Z8: the credential store must never claim plaintext file persistence.
    try:
        store = OntCredentialStore(prefer_os=True)
        status = store.describe()
        ok = status["tier"] in ("os", "memory") and (
            status["survives_restart"] is (status["tier"] == "os")
        )
        record("credential store tier is honest", ok, str(status["tier"]))
    except Exception as exc:  # noqa: BLE001
        record("credential store tier is honest", False, repr(exc))

    return results
