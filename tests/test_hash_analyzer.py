"""SHA-256 analyzer tests, including known-answer vectors."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.hash_analyzer import (
    HashAnalyzer,
    compare_hashes,
    is_sha256_hex,
    normalize_hash,
    sha256_file,
    sha256_text,
)
from app.security import ValidationError

ABC_DIGEST = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
EMPTY_DIGEST = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


# ------------------------------------------------------------ known answers
def test_sha256_text_known_vectors() -> None:
    assert sha256_text("abc") == ABC_DIGEST
    assert sha256_text("") == EMPTY_DIGEST


def test_sha256_text_rejects_non_string() -> None:
    with pytest.raises(ValidationError):
        sha256_text(123)  # type: ignore[arg-type]


def test_sha256_text_enforces_size_limit() -> None:
    with pytest.raises(ValidationError):
        sha256_text("a" * (8 * 1024 * 1024 + 1))


# -------------------------------------------------------------------- files
def test_sha256_file_matches_text_digest(tmp_path: Path) -> None:
    target = tmp_path / "payload.bin"
    target.write_bytes(b"abc")
    digest, size = sha256_file(target)
    assert digest == ABC_DIGEST
    assert size == 3


def test_sha256_file_rejects_missing_path(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        sha256_file(tmp_path / "absent.bin")


def test_sha256_file_rejects_directory(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        sha256_file(tmp_path)


def test_sha256_file_enforces_max_bytes(tmp_path: Path) -> None:
    target = tmp_path / "big.bin"
    target.write_bytes(b"0123456789")
    with pytest.raises(ValidationError):
        sha256_file(target, max_bytes=4)


def test_sha256_file_streams_large_payload(tmp_path: Path) -> None:
    target = tmp_path / "large.bin"
    payload = bytes(range(256)) * 8192  # 2 MiB, spans multiple chunk reads
    target.write_bytes(payload)
    digest, size = sha256_file(target)
    assert size == len(payload)
    assert digest == sha256_text(payload.decode("latin-1"), encoding="latin-1")


# ------------------------------------------------------------------- format
def test_normalize_hash_lowercases_and_trims() -> None:
    assert normalize_hash("  " + ABC_DIGEST.upper() + "  ") == ABC_DIGEST


@pytest.mark.parametrize("value", ["", "zz", ABC_DIGEST[:-1], ABC_DIGEST + "0", "g" * 64, None])
def test_normalize_hash_rejects_invalid(value: object) -> None:
    with pytest.raises(ValidationError):
        normalize_hash(value)  # type: ignore[arg-type]


def test_is_sha256_hex() -> None:
    assert is_sha256_hex(ABC_DIGEST) is True
    assert is_sha256_hex(ABC_DIGEST.upper()) is True
    assert is_sha256_hex("abc") is False
    assert is_sha256_hex(None) is False


# ---------------------------------------------------------------- comparison
def test_compare_hashes_reports_match() -> None:
    result = compare_hashes(ABC_DIGEST, ABC_DIGEST.upper())
    assert result.match is True
    assert result.note == "digests are identical"
    assert result.to_dict()["match"] is True


def test_compare_hashes_reports_difference_position() -> None:
    other = "f" + ABC_DIGEST[1:]
    result = compare_hashes(ABC_DIGEST, other)
    assert result.match is False
    assert "character 1" in result.note


def test_compare_hashes_handles_invalid_input() -> None:
    result = compare_hashes("nope", ABC_DIGEST)
    assert result.match is False
    assert result.note.startswith("invalid input")


# ----------------------------------------------------------------- collector
def test_analyzer_collects_and_exports(tmp_path: Path) -> None:
    target = tmp_path / "sample.txt"
    target.write_bytes(b"abc")
    analyzer = HashAnalyzer()
    text_result = analyzer.add_text("vector", "abc")
    file_result = analyzer.add_file(target)
    assert text_result.digest == file_result.digest == ABC_DIGEST
    assert file_result.label == "sample.txt"

    json_path = analyzer.export_json(tmp_path / "out.json")
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["schema_version"] == HashAnalyzer.schema_version
    assert len(payload["results"]) == 2
    assert payload["results"][0]["sha256"] == ABC_DIGEST

    csv_path = analyzer.export_csv(tmp_path / "out.csv")
    lines = csv_path.read_text(encoding="utf-8").strip().splitlines()
    assert lines[0] == "kind,label,sha256,size_bytes"
    assert len(lines) == 3
    assert ABC_DIGEST in lines[1]

    analyzer.clear()
    assert analyzer.results == []


def test_analyzer_labels_empty_text() -> None:
    assert HashAnalyzer().add_text("", "abc").label == "(unnamed text)"


def test_export_csv_sanitises_label_delimiters(tmp_path: Path) -> None:
    analyzer = HashAnalyzer()
    analyzer.add_text('a,b"c', "abc")
    content = analyzer.export_csv(tmp_path / "out.csv").read_text(encoding="utf-8")
    assert "a;b'c" in content
