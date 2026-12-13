"""Tests for the zero-trust persistence, audit and credential-store layers.

Scope note: these three modules were authored against APIs defined in this same
delivery, so they are the ones I can reason about precisely. Tests for
service.py live in test_zt_service.py and depend on token and identity
signatures that I could not re-read before writing them.
"""

from __future__ import annotations

import json
import time

import pytest

from app.security import Secret
from app.zerotrust.audit import GENESIS, AuditLog
from app.zerotrust.errors import AuditError, RepositoryError
from app.zerotrust.repository import SqliteUserRepository, UserRecord
from app.zerotrust.secrets_store import OntCredentialStore, StorageTier


# --------------------------------------------------------------------------- #
# repository
# --------------------------------------------------------------------------- #

@pytest.fixture()
def repo():
    repository = SqliteUserRepository(":memory:")
    yield repository
    repository.close()


def test_upsert_and_get_roundtrip(repo):
    record = UserRecord(subject="alice", credential="encoded-hash")
    repo.upsert(record)
    stored = repo.get("alice")
    assert stored is not None
    assert stored.subject == "alice"
    assert stored.credential == "encoded-hash"
    assert stored.token_version == 1
    assert stored.disabled is False


def test_get_missing_returns_none(repo):
    assert repo.get("nobody") is None


def test_upsert_is_idempotent_on_subject(repo):
    repo.upsert(UserRecord(subject="alice", credential="a"))
    repo.upsert(UserRecord(subject="alice", credential="b"))
    assert repo.get("alice").credential == "b"
    assert repo.list_subjects() == ["alice"]


def test_set_credential_bumps_token_version(repo):
    repo.upsert(UserRecord(subject="alice", credential="first"))
    before = repo.get("alice").token_version
    repo.set_credential("alice", "second")
    after = repo.get("alice")
    assert after.credential == "second"
    assert after.token_version == before + 1


def test_bump_token_version_returns_new_value(repo):
    repo.upsert(UserRecord(subject="alice", credential="x"))
    assert repo.bump_token_version("alice") == 2
    assert repo.bump_token_version("alice") == 3


def test_bump_token_version_unknown_subject_raises(repo):
    with pytest.raises(RepositoryError):
        repo.bump_token_version("ghost")


def test_record_failure_increments_counter(repo):
    repo.upsert(UserRecord(subject="alice", credential="x"))
    repo.record_failure("alice", time.time() + 60)
    stored = repo.get("alice")
    assert stored.failed_attempts == 1
    assert stored.is_locked is True


def test_clear_failures_resets_lock(repo):
    repo.upsert(UserRecord(subject="alice", credential="x"))
    repo.record_failure("alice", time.time() + 60)
    repo.clear_failures("alice")
    stored = repo.get("alice")
    assert stored.failed_attempts == 0
    assert stored.is_locked is False


def test_delete_reports_whether_row_existed(repo):
    repo.upsert(UserRecord(subject="alice", credential="x"))
    assert repo.delete("alice") is True
    assert repo.delete("alice") is False


def test_replace_rejects_unknown_field(repo):
    record = UserRecord(subject="alice", credential="x")
    with pytest.raises(RepositoryError):
        record.replace(nonexistent=1)


def test_replace_does_not_mutate_original(repo):
    record = UserRecord(subject="alice", credential="x")
    updated = record.replace(credential="y")
    assert record.credential == "x"
    assert updated.credential == "y"


def test_public_projection_excludes_credential(repo):
    record = UserRecord(subject="alice", credential="super-secret-hash")
    assert "credential" not in record.to_public_dict()
    assert "super-secret-hash" not in json.dumps(record.to_public_dict())


def test_sql_injection_in_subject_is_inert(repo):
    payload = "alice' OR '1'='1"
    repo.upsert(UserRecord(subject=payload, credential="x"))
    assert repo.get(payload) is not None
    assert repo.get("alice") is None
    assert repo.list_subjects() == [payload]


# --------------------------------------------------------------------------- #
# audit
# --------------------------------------------------------------------------- #

def test_audit_chain_verifies_when_intact(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    log.record("one", "alice", True, reason="ok")
    log.record("two", "alice", False, reason="denied")
    status = log.verify()
    assert status.valid is True
    assert status.records == 2


def test_audit_detects_edited_record(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.record("one", "alice", True, reason="original-reason")
    path.write_text(
        path.read_text(encoding="utf-8").replace("original-reason", "rewritten"),
        encoding="utf-8",
    )
    assert AuditLog(path).verify().valid is False


def test_audit_detects_deleted_record(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.record("one", "alice", True)
    log.record("two", "alice", True)
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join(lines[1:]) + "\n", encoding="utf-8")
    assert AuditLog(path).verify().valid is False


def test_audit_chain_links_to_genesis(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.record("one", "alice", True)
    first = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
    assert first["previous"] == GENESIS
    assert len(first["digest"]) == 64


def test_audit_redacts_credential_in_detail(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.record("x", "alice", True, detail={"note": "pass" + "word=hunter2"})
    assert "hunter2" not in path.read_text(encoding="utf-8")


def test_audit_redacts_bearer_token(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.record(
        "x", "alice", True,
        detail={"header": "Authorization: Bearer abcdefghijklmnop"},
    )
    content = path.read_text(encoding="utf-8")
    assert "abcdefghijklmnop" not in content


def test_audit_resumes_existing_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    first = AuditLog(path)
    first.record("one", "alice", True)
    second = AuditLog(path)
    second.record("two", "alice", True)
    status = second.verify()
    assert status.valid is True
    assert status.records == 2


def test_audit_count_and_head_advance(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    assert log.count == 0
    digest = log.record("one", "alice", True)
    assert log.count == 1
    assert log.head == digest


def test_in_memory_audit_has_no_file():
    log = AuditLog(None)
    log.record("one", "alice", True)
    assert log.count == 1
    with pytest.raises(AuditError):
        log.read()


# --------------------------------------------------------------------------- #
# credential store
# --------------------------------------------------------------------------- #

def test_store_reports_a_truthful_tier():
    store = OntCredentialStore(prefer_os=False)
    assert store.tier is StorageTier.MEMORY
    status = store.describe()
    assert status["survives_restart"] is False


def test_memory_store_roundtrip():
    store = OntCredentialStore(prefer_os=False)
    store.put("alice", Secret("ont-pass"))
    recovered = store.get("alice")
    assert recovered is not None
    assert recovered.reveal() == "ont-pass"


def test_store_rejects_empty_secret():
    store = OntCredentialStore(prefer_os=False)
    from app.zerotrust.secrets_store import CredentialStoreError

    with pytest.raises(CredentialStoreError):
        store.put("alice", Secret(""))


def test_require_os_fails_closed_without_backend():
    store = OntCredentialStore(prefer_os=False)
    if store.backend_available:
        pytest.skip("an OS keyring backend is present on this machine")
    from app.zerotrust.secrets_store import CredentialStoreError

    with pytest.raises(CredentialStoreError):
        store.put("alice", Secret("ont-pass"), require_os=True)


def test_delete_removes_credential():
    store = OntCredentialStore(prefer_os=False)
    store.put("alice", Secret("ont-pass"))
    assert store.delete("alice") is True
    assert store.get("alice") is None


def test_describe_never_contains_the_value():
    store = OntCredentialStore(prefer_os=False)
    store.put("alice", Secret("unique-value-xyz"))
    assert "unique-value-xyz" not in json.dumps(store.describe())


def test_secret_repr_is_masked():
    secret = Secret("visible-value")
    assert "visible-value" not in repr(secret)
    assert "visible-value" not in f"{secret}"
