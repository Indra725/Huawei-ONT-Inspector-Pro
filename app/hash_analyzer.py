"""SHA-256 analysis utilities.

Scope limits enforced by design:
  * This module computes and compares digests only.
  * It does not derive, replace or emulate device authentication digests, and it
    offers no facility to write a computed digest anywhere on a device.

Hash comparison is constant time, and all exported artefacts are plain text or
JSON with an explicit schema version.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .security import ValidationError, secrets_equal

CHUNK_SIZE = 1024 * 1024
MAX_TEXT_BYTES = 8 * 1024 * 1024
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA256_LOOSE_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def normalize_hash(value: str) -> str:
    """Return a lower-case, whitespace-trimmed hex string, validated as SHA-256."""
    if not isinstance(value, str):
        raise ValidationError("hash must be a string")
    candidate = value.strip().lower()
    if not _SHA256_LOOSE_RE.match(candidate):
        raise ValidationError("value is not a 64-character hexadecimal SHA-256 digest")
    return candidate


def is_sha256_hex(value: object) -> bool:
    """True when the value is a syntactically valid SHA-256 hex digest."""
    return isinstance(value, str) and bool(_SHA256_RE.match(value.strip().lower()))


def sha256_text(text: str, *, encoding: str = "utf-8") -> str:
    """Return the SHA-256 of a text value."""
    if not isinstance(text, str):
        raise ValidationError("text must be a string")
    raw = text.encode(encoding, errors="strict")
    if len(raw) > MAX_TEXT_BYTES:
        raise ValidationError(f"text exceeds {MAX_TEXT_BYTES} bytes")
    return hashlib.sha256(raw).hexdigest()


def sha256_file(path: str | os.PathLike[str], *, max_bytes: int | None = None) -> tuple[str, int]:
    """Return (hexdigest, byte_count) for a regular file, streamed in chunks."""
    target = Path(path)
    if not target.is_file():
        raise ValidationError("path is not a regular file")
    if max_bytes is not None and target.stat().st_size > max_bytes:
        raise ValidationError(f"file exceeds the {max_bytes} byte limit")
    digest = hashlib.sha256()
    total = 0
    with target.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            total += len(chunk)
            digest.update(chunk)
    return digest.hexdigest(), total


@dataclass
class ComparisonResult:
    """Outcome of comparing two digests."""

    match: bool
    left: str
    right: str
    note: str = ""

    def to_dict(self) -> dict[str, object]:
        return {"match": self.match, "left": self.left, "right": self.right, "note": self.note}


def compare_hashes(left: str, right: str) -> ComparisonResult:
    """Compare two digests in constant time, with a helpful note on failure."""
    try:
        left_norm = normalize_hash(left)
        right_norm = normalize_hash(right)
    except ValidationError as exc:
        return ComparisonResult(match=False, left=str(left).strip(), right=str(right).strip(),
                                note=f"invalid input: {exc}")
    if secrets_equal(left_norm, right_norm):
        return ComparisonResult(match=True, left=left_norm, right=right_norm,
                                note="digests are identical")
    first_diff = next(
        (index for index, (a, b) in enumerate(zip(left_norm, right_norm)) if a != b), 0
    )
    return ComparisonResult(
        match=False,
        left=left_norm,
        right=right_norm,
        note=f"digests differ starting at character {first_diff + 1}",
    )


@dataclass
class HashResult:
    """One analysis record."""

    kind: str
    label: str
    digest: str
    size_bytes: int = 0
    extra: dict[str, object] = field(default_factory=dict)


class HashAnalyzer:
    """Collects digest results and exports them as JSON or CSV."""

    schema_version = 1

    def __init__(self) -> None:
        self.results: list[HashResult] = []

    def add_text(self, label: str, text: str) -> HashResult:
        result = HashResult(
            kind="text",
            label=label or "(unnamed text)",
            digest=sha256_text(text),
            size_bytes=len(text.encode("utf-8")),
        )
        self.results.append(result)
        return result

    def add_file(self, path: str | os.PathLike[str]) -> HashResult:
        digest, size = sha256_file(path)
        result = HashResult(kind="file", label=str(Path(path).name), digest=digest, size_bytes=size)
        self.results.append(result)
        return result

    def clear(self) -> None:
        self.results.clear()

    def export_json(self, path: str | os.PathLike[str]) -> Path:
        target = Path(path)
        payload = {
            "schema_version": self.schema_version,
            "tool": "Universal ONT Inspector Pro",
            "purpose": "digest computation only; no device authentication data",
            "results": [
                {
                    "kind": item.kind,
                    "label": item.label,
                    "sha256": item.digest,
                    "size_bytes": item.size_bytes,
                    **item.extra,
                }
                for item in self.results
            ],
        }
        target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return target

    def export_csv(self, path: str | os.PathLike[str]) -> Path:
        target = Path(path)
        lines = ["kind,label,sha256,size_bytes"]
        for item in self.results:
            label = item.label.replace('"', "'").replace(",", ";")
            lines.append(f'{item.kind},"{label}",{item.digest},{item.size_bytes}')
        target.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return target


__all__ = [
    "HashAnalyzer",
    "HashResult",
    "ComparisonResult",
    "compare_hashes",
    "sha256_file",
    "sha256_text",
    "normalize_hash",
    "is_sha256_hex",
]
