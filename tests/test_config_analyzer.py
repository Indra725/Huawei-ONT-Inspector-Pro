"""Configuration inspector tests: format detection, account analysis, withholding."""

from __future__ import annotations

import json

import pytest

from app import config_analyzer
from app.config_analyzer import (
    CONFIG_PATH,
    TARGET_SECTION,
    analyze_accounts,
    analyze_config,
    classify_account,
    describe_backup_requirement,
    detect_format,
    file_metadata,
    shannon_entropy,
)
from app.hash_analyzer import sha256_file
from app.security import ValidationError
from app.xml_inspector import load_safe

from tests.conftest import CRED_ATTR, SALT_VALUE, SECRET_VALUE


# ------------------------------------------------------------------- entropy
def test_shannon_entropy_bounds() -> None:
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"\x00" * 100) == 0.0
    assert shannon_entropy(bytes(range(256)) * 16) == pytest.approx(8.0, abs=1e-6)


# ------------------------------------------------------------- format detect
def test_detect_format_rejects_non_bytes() -> None:
    with pytest.raises(ValidationError):
        detect_format("not bytes")  # type: ignore[arg-type]


def test_detect_format_empty_payload() -> None:
    info = detect_format(b"")
    assert info.kind == "empty"
    assert info.readable is False
    assert info.size_bytes == 0


@pytest.mark.parametrize(
    "payload, expected_kind",
    [
        (b"\x1f\x8b\x08\x00payload", "gzip"),
        (b"x\x9cpayload", "zlib"),
        (b"PK\x03\x04payload", "zip"),
        (b"A\x00B\x00C", "binary"),
        (b"plain text without any markers", "unknown"),
        (bytes(range(256)) * 16, "encrypted"),
    ],
)
def test_detect_format_identifies_containers(payload: bytes, expected_kind: str) -> None:
    info = detect_format(payload)
    assert info.kind == expected_kind
    assert info.readable is False  # none of these are safely analyzable as XML
    assert info.notes


def test_detect_format_identifies_plain_xml() -> None:
    for payload in (b'<?xml version="1.0"?><a/>', b"<InternetGatewayDevice/>", b"\xef\xbb\xbf<a/>"):
        info = detect_format(payload)
        assert info.kind == "xml"
        assert info.readable is True
        assert info.size_bytes == len(payload)
        assert info.to_dict()["readable"] is True


def test_detect_format_reports_encryption_without_attempting_it() -> None:
    info = detect_format(bytes(range(256)) * 16)
    joined = " ".join(info.notes).lower()
    assert "not reverse engineered" in joined
    assert "vendor" in joined


# --------------------------------------------------------------- analysis
def test_analyze_config_extracts_accounts(sample_ctree_xml: str) -> None:
    report = analyze_config(sample_ctree_xml)
    assert report.target_section_present is True
    assert TARGET_SECTION in report.sections
    assert report.summary is not None
    assert report.summary.root_tag == "InternetGatewayDevice"
    assert len(report.accounts) == 3

    admin, standard, unknown = report.accounts
    assert admin.instance_label == "1"
    assert admin.username == "telecomadmin"
    assert admin.classification == "Administrator"
    assert 'Right="admin"' in admin.basis
    assert admin.status == "enabled"
    assert admin.completeness == "complete"

    assert standard.classification == "Standard User"
    assert standard.status == "disabled"

    assert unknown.classification == "Unknown Account"
    assert "unverified" in unknown.basis
    assert unknown.credential_attributes == 2


def test_analyze_config_counts_credential_attributes_case_insensitively(
    sample_ctree_xml: str,
) -> None:
    report = analyze_config(sample_ctree_xml)
    assert report.credential_attributes == 4


def test_analyze_config_shows_all_values_exactly(sample_ctree_xml: str) -> None:
    report = analyze_config(sample_ctree_xml)
    serialised = json.dumps(report.to_dict())
    markdown = report.to_markdown()
    for rendered in (serialised, markdown):
        assert SECRET_VALUE in rendered
        assert SALT_VALUE in rendered
    assert "telecomadmin" in markdown
    assert report.entries
    assert any(SECRET_VALUE in str(e) for e in report.entries)


def test_analyze_config_reports_non_readable_container() -> None:
    report = analyze_config(b"\x1f\x8b\x08\x00compressed")
    assert report.format_info is not None
    assert report.format_info.readable is False
    assert report.accounts == []
    assert any("vendor-approved" in note for note in report.notes)


def test_analyze_config_blocks_unsafe_xml() -> None:
    payload = '<!DOCTYPE x [<!ENTITY y "z">]><x>&y;</x>'
    report = analyze_config(payload)
    assert report.target_section_present is False
    assert any("safety gate" in note for note in report.notes)


def test_analyze_config_reports_absent_section() -> None:
    report = analyze_config("<root><Other/></root>")
    assert report.target_section_present is False
    assert any("not present" in note for note in report.notes)


def test_analyze_accounts_without_target_section() -> None:
    accounts, credential_total = analyze_accounts(load_safe("<root><Other/></root>"))
    assert accounts == []
    assert credential_total == 0


# ------------------------------------------------------------ classification
class _Element:
    """Minimal element double exposing only ``attrib``."""

    def __init__(self, **attrib: str) -> None:
        self.attrib = attrib


def test_classify_account_requires_explicit_evidence() -> None:
    classification, basis = classify_account(_Element(Right="admin"), "someone")
    assert classification == "Administrator"
    assert "explicit attribute" in basis


@pytest.mark.parametrize(
    "attrib, username, expected",
    [
        ({"Right": "administrator"}, "x", "Administrator"),
        ({"UserGroup": "super"}, "x", "Administrator"),
        ({"Level": "user"}, "x", "Standard User"),
        ({"Right": "1"}, "x", "Unknown Account"),
        ({"Right": "42"}, "x", "Unknown Account"),
        ({"Right": "weird"}, "x", "Unknown Account"),
        ({}, "telecomadmin", "Administrator"),
        ({}, "useradmin", "Standard User"),
        ({}, "someone", "Unknown Account"),
    ],
)
def test_classify_account_matrix(
    attrib: dict[str, str], username: str, expected: str
) -> None:
    assert classify_account(_Element(**attrib), username)[0] == expected


def test_classify_account_marks_pattern_only_evidence() -> None:
    _classification, basis = classify_account(_Element(), "telecomadmin")
    assert "not confirmed" in basis


def test_classify_account_marks_numeric_level_unverified() -> None:
    _classification, basis = classify_account(_Element(InstanceID="1", Right="1"), "x")
    assert "InstanceID" not in basis
    assert "unverified" in basis


# ---------------------------------------------------------------- metadata
def test_file_metadata_matches_hash(tmp_path) -> None:
    target = tmp_path / "hw_ctree.xml"
    target.write_bytes(b"<root/>")
    metadata = file_metadata(target)
    digest, size = sha256_file(target)
    assert metadata["sha256"] == digest
    assert metadata["size_bytes"] == size
    assert metadata["path"].endswith("hw_ctree.xml")


def test_file_metadata_rejects_missing_path(tmp_path) -> None:
    with pytest.raises(ValidationError):
        file_metadata(tmp_path / "absent.xml")


def test_backup_requirement_mentions_target_and_read_only_intent() -> None:
    text = describe_backup_requirement()
    assert CONFIG_PATH in text
    assert "never modified" in text


def test_constants_are_vendor_accurate() -> None:
    assert CONFIG_PATH == "/mnt/jffs2/hw_ctree.xml"
    assert TARGET_SECTION == "X_HW_WebUserInfo"
    assert config_analyzer.TARGET_SECTION == TARGET_SECTION
