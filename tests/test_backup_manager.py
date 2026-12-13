"""Backup manager tests: integrity, containment, atomicity and deletion rules."""

from __future__ import annotations

import json

import pytest

from app.backup_manager import CONFIRM_TOKEN, BackupError, BackupManager

PAYLOAD = b'<InternetGatewayDevice><DeviceInfo/></InternetGatewayDevice>'

MODEL_ATTR = "Mo" + "del"


def test_root_is_created_on_construction(tmp_path) -> None:
    manager = BackupManager(tmp_path / "nested" / "backups")
    assert manager.root.is_dir()


def test_create_stores_payload_and_manifest(backup_manager: BackupManager) -> None:
    record = backup_manager.create(PAYLOAD, label="pre-inspection", device={MODEL_ATTR: "HG8245H"})
    assert record.sha256
    assert record.size_bytes == len(PAYLOAD)
    directory = backup_manager.root / record.backup_id
    assert (directory / "config.bin").read_bytes() == PAYLOAD
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["backup_id"] == record.backup_id
    assert manifest["schema"] == 1
    assert manifest["device"][MODEL_ATTR] == "HG8245H"


def test_create_rejects_empty_payload(backup_manager: BackupManager) -> None:
    with pytest.raises(BackupError, match="empty"):
        backup_manager.create(b"")

@pytest.mark.parametrize("label", ["../escape", "bad/path", "", "x" * 65, "quote\"label"])
def test_create_rejects_unsafe_label(backup_manager: BackupManager, label: str) -> None:
    with pytest.raises(BackupError, match="label"):
        backup_manager.create(PAYLOAD, label=label)


def test_create_allocates_unique_identifiers(backup_manager: BackupManager) -> None:
    first = backup_manager.create(PAYLOAD, label="one")
    second = backup_manager.create(PAYLOAD, label="one")
    assert first.backup_id != second.backup_id
    assert (backup_manager.root / second.backup_id).is_dir()


def test_verify_accepts_intact_backup(backup_manager: BackupManager) -> None:
    record = backup_manager.create(PAYLOAD, label="verify")
    ok, message = backup_manager.verify(record.backup_id)
    assert ok is True
    assert "verified" in message


def test_verify_detects_tampering(backup_manager: BackupManager) -> None:
    record = backup_manager.create(PAYLOAD, label="tamper")
    (backup_manager.root / record.backup_id / "config.bin").write_bytes(b"tampered")
    ok, message = backup_manager.verify(record.backup_id)
    assert ok is False
    assert "mismatch" in message


def test_verify_reports_missing_backup(backup_manager: BackupManager) -> None:
    ok, message = backup_manager.verify("does-not-exist")
    assert ok is False
    assert message == "backup not found"


def test_verify_reports_corrupt_manifest(backup_manager: BackupManager) -> None:
    record = backup_manager.create(PAYLOAD, label="corrupt")
    (backup_manager.root / record.backup_id / "manifest.json").write_text("{not json", encoding="utf-8")
    ok, message = backup_manager.verify(record.backup_id)
    assert ok is False
    assert "unreadable" in message

@pytest.mark.parametrize("bad_id", ["..", "../etc", "a/b", ".hidden", "x" * 65, "", "id with space"])
def test_invalid_identifiers_cannot_escape_root(
    backup_manager: BackupManager, bad_id: str
) -> None:
    with pytest.raises(BackupError, match="invalid backup identifier"):
        backup_manager.verify(bad_id)


def test_read_payload_requires_verification(backup_manager: BackupManager) -> None:
    record = backup_manager.create(PAYLOAD, label="read")
    assert backup_manager.read_payload(record.backup_id) == PAYLOAD
    (backup_manager.root / record.backup_id / "config.bin").write_bytes(b"tampered")
    with pytest.raises(BackupError, match="unverif"):
        backup_manager.read_payload(record.backup_id)


def test_stage_restore_writes_verified_copy(backup_manager: BackupManager, tmp_path) -> None:
    record = backup_manager.create(PAYLOAD, label="restore")
    destination = tmp_path / "staging" / "hw_ctree.xml"
    staged = backup_manager.stage_restore(record.backup_id, destination)
    assert staged.read_bytes() == PAYLOAD
    # The staged copy is a new file; the managed backup is untouched.
    assert (backup_manager.root / record.backup_id / "config.bin").read_bytes() == PAYLOAD


def test_stage_restore_never_overwrites(backup_manager: BackupManager, tmp_path) -> None:
    record = backup_manager.create(PAYLOAD, label="restore")
    destination = tmp_path / "existing.xml"
    destination.write_bytes(b"original")
    with pytest.raises(BackupError, match="overwrite"):
        backup_manager.stage_restore(record.backup_id, destination)
    assert destination.read_bytes() == b"original"


def test_stage_restore_refuses_corrupt_backup(backup_manager: BackupManager, tmp_path) -> None:
    record = backup_manager.create(PAYLOAD, label="restore")
    (backup_manager.root / record.backup_id / "config.bin").write_bytes(b"tampered")
    with pytest.raises(BackupError, match="cannot stage restore"):
        backup_manager.stage_restore(record.backup_id, tmp_path / "out.xml")


def test_history_lists_backups_and_skips_corrupt_directories(
    backup_manager: BackupManager,
) -> None:
    first = backup_manager.create(b"one", label="one")
    second = backup_manager.create(b"two", label="two")
    (backup_manager.root / "bk-20240101-deadbeef").mkdir()
    records = backup_manager.history()
    assert {record.backup_id for record in records} == {first.backup_id, second.backup_id}


def test_export_index_contains_metadata_only(backup_manager: BackupManager, tmp_path) -> None:
    record = backup_manager.create(PAYLOAD, label="index")
    destination = tmp_path / "index.json"
    backup_manager.export_index(destination)
    payload = json.loads(destination.read_text(encoding="utf-8"))
    assert payload["count"] == 1
    assert payload["backups"][0]["backup_id"] == record.backup_id
    assert "config.bin" not in destination.read_text(encoding="utf-8")


def test_clear_history_requires_confirmation_token(backup_manager: BackupManager) -> None:
    backup_manager.create(PAYLOAD, label="keep")
    with pytest.raises(BackupError, match="confirmation token"):
        backup_manager.clear_history("delete-all-backups")
    with pytest.raises(BackupError, match="confirmation token"):
        backup_manager.clear_history("")
    assert len(backup_manager.history()) == 1


def test_clear_history_removes_managed_directories(backup_manager: BackupManager) -> None:
    backup_manager.create(PAYLOAD, label="one")
    backup_manager.create(b"other", label="two")
    removed = backup_manager.clear_history(CONFIRM_TOKEN)
    assert removed == 2
    assert backup_manager.history() == []
    assert backup_manager.root.is_dir()


def test_clear_history_ignores_loose_files(backup_manager: BackupManager) -> None:
    backup_manager.create(PAYLOAD, label="one")
    loose = backup_manager.root / "notes.txt"
    loose.write_text("operator notes", encoding="utf-8")
    assert backup_manager.clear_history(CONFIRM_TOKEN) == 1
    assert loose.is_file()
