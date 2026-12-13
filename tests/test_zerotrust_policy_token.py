"""Tests for the policy engine and token service.

Both are dependency-light, so they are the parts of the security module whose
behaviour can be pinned down without the SQLite and keyring layers.
"""

from __future__ import annotations

import pytest

from app.security import Secret
from app.zerotrust.crypto import Keyring
from app.zerotrust.errors import TokenError, ValidationError
from app.zerotrust.identity import Principal
from app.zerotrust.policy import Decision, PolicyEngine, PolicyRequest, Resource, Rule
from app.zerotrust.tokens import ReplayCache, TokenService, validate_capability


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #

def owner_principal(**overrides) -> Principal:
    data = {
        "subject": "alice",
        "session_id": "sess-1",
        "capabilities": ("device:read:own",),
        "amr": ("local",),
        "token_version": 1,
    }
    data.update(overrides)
    return Principal(**data)


def request(action="read", resource=None, principal=None, context=None) -> PolicyRequest:
    return PolicyRequest(
        principal=principal or owner_principal(),
        action=action,
        resource=resource or Resource("device", "dev-1", "alice"),
        context=context or {},
    )


# --------------------------------------------------------------------------- #
# policy engine
# --------------------------------------------------------------------------- #

def test_empty_engine_denies_everything():
    decision = PolicyEngine([]).evaluate(request())
    assert decision.allowed is False


def test_matching_allow_rule_permits():
    engine = PolicyEngine([
        Rule("allow-read", "device:read:own", "read", "device", require_owner=True)
    ])
    assert engine.evaluate(request()).allowed is True


def test_missing_capability_denies():
    engine = PolicyEngine([
        Rule("allow-read", "device:read:own", "read", "device", require_owner=True)
    ])
    principal = owner_principal(capabilities=("device:write:own",))
    assert engine.evaluate(request(principal=principal)).allowed is False


def test_wrong_action_denies():
    engine = PolicyEngine([
        Rule("allow-read", "device:read:own", "read", "device", require_owner=True)
    ])
    assert engine.evaluate(request(action="purge")).allowed is False


def test_wrong_resource_type_denies():
    engine = PolicyEngine([
        Rule("allow-read", "device:read:own", "read", "device", require_owner=True)
    ])
    resource = Resource("backup", "b-1", "alice")
    assert engine.evaluate(request(resource=resource)).allowed is False


def test_owner_mismatch_denies_when_owner_required():
    engine = PolicyEngine([
        Rule("allow-read", "device:read:own", "read", "device", require_owner=True)
    ])
    resource = Resource("device", "dev-1", "bob")
    assert engine.evaluate(request(resource=resource)).allowed is False


def test_deny_rule_outranks_allow_rule():
    engine = PolicyEngine([
        Rule("allow", "backup:purge:own", "purge", "backup", require_owner=True),
        Rule("deny", "backup:purge:own", "purge", "backup", effect="deny"),
    ])
    principal = owner_principal(capabilities=("backup:purge:own",))
    resource = Resource("backup", "b1", "alice")
    decision = engine.evaluate(request(action="purge", resource=resource, principal=principal))
    assert decision.allowed is False


def test_deny_applies_even_without_the_capability():
    """Z2: a deny must not be conditional on the capability it withholds."""
    engine = PolicyEngine([
        Rule("deny", "backup:purge:own", "purge", "backup", effect="deny"),
    ])
    principal = owner_principal(capabilities=())
    resource = Resource("backup", "b1", "alice")
    decision = engine.evaluate(request(action="purge", resource=resource, principal=principal))
    assert decision.allowed is False
    assert "deny" in decision.reason.lower()


def test_decision_carries_a_reason():
    decision = PolicyEngine([]).evaluate(request())
    assert isinstance(decision, Decision)
    assert decision.reason


# --------------------------------------------------------------------------- #
# capability validation
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("capability", ["device:*", "*", "a:b:*", "system:all:any"])
def test_wildcard_capability_rejected(capability):
    with pytest.raises(ValidationError):
        validate_capability(capability)


@pytest.mark.parametrize("capability", ["", " ", "a", "a:b", "A:B:C", "a:b:c:d"])
def test_malformed_capability_rejected(capability):
    with pytest.raises(ValidationError):
        validate_capability(capability)


@pytest.mark.parametrize("capability", ["device:read:own", "backup:purge:own"])
def test_valid_capability_accepted(capability):
    assert validate_capability(capability) == capability


# --------------------------------------------------------------------------- #
# token service
# --------------------------------------------------------------------------- #

@pytest.fixture()
def token_service():
    keyring = Keyring({"k1": Secret("k" * 32)}, active_kid="k1")
    return TokenService(keyring, ReplayCache(), audience="app", issuer="test")


def test_issue_and_verify_roundtrip(token_service):
    token, claims = token_service.issue(owner_principal())
    verified = token_service.verify(token)
    assert verified.subject == "alice"
    assert verified.session_id == claims.session_id


def test_forged_signature_rejected(token_service):
    token, _ = token_service.issue(owner_principal())
    last = token[-1]
    forged = token[:-1] + ("A" if last != "A" else "B")
    with pytest.raises(TokenError):
        token_service.verify(forged)


def test_malformed_token_rejected(token_service):
    with pytest.raises(TokenError):
        token_service.verify("not-a-token")


def test_empty_token_rejected(token_service):
    with pytest.raises(TokenError):
        token_service.verify("")


def test_replay_rejected_on_second_use(token_service):
    token, _ = token_service.issue(owner_principal())
    token_service.verify(token)
    with pytest.raises(TokenError):
        token_service.verify(token)


def test_forged_token_does_not_consume_replay_slot(token_service):
    """Z5: an unauthenticated peer must not be able to poison the cache."""
    token, _ = token_service.issue(owner_principal())
    last = token[-1]
    forged = token[:-1] + ("A" if last != "A" else "B")
    with pytest.raises(TokenError):
        token_service.verify(forged)
    # The legitimate token must still be usable exactly once.
    assert token_service.verify(token).subject == "alice"


def test_wrong_audience_rejected():
    keyring = Keyring({"k1": Secret("k" * 32)}, active_kid="k1")
    issuer = TokenService(keyring, ReplayCache(), audience="app", issuer="test")
    verifier = TokenService(keyring, ReplayCache(), audience="other", issuer="test")
    token, _ = issuer.issue(owner_principal())
    with pytest.raises(TokenError):
        verifier.verify(token)


def test_wrong_issuer_rejected():
    keyring = Keyring({"k1": Secret("k" * 32)}, active_kid="k1")
    issuer = TokenService(keyring, ReplayCache(), audience="app", issuer="test")
    verifier = TokenService(keyring, ReplayCache(), audience="app", issuer="other")
    token, _ = issuer.issue(owner_principal())
    with pytest.raises(TokenError):
        verifier.verify(token)


def test_unknown_key_id_rejected():
    issuer_keyring = Keyring({"k1": Secret("k" * 32)}, active_kid="k1")
    other_keyring = Keyring({"k2": Secret("z" * 32)}, active_kid="k2")
    token, _ = TokenService(issuer_keyring, ReplayCache(), audience="app", issuer="t").issue(
        owner_principal()
    )
    with pytest.raises(TokenError):
        TokenService(other_keyring, ReplayCache(), audience="app", issuer="t").verify(token)


def test_expired_token_rejected(token_service):
    token, _ = token_service.issue(owner_principal(), lifetime_s=-1)
    with pytest.raises(TokenError):
        token_service.verify(token)
