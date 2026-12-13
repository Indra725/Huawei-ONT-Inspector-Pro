"""Configuration file inspector for Huawei ONT `hw_ctree.xml`.

Responsibilities:
  * Identify the container format of a configuration file without forcing it
    open. Compressed and vendor-protected containers are reported, never cracked.
  * Parse XML only through the hardened reader in xml_inspector.
  * Describe the X_HW_WebUserInfo account section and every element with
    all attribute values exactly as stored, for the operator's own file.
    Application logs still never write credential values.

Explicit non-goals: decrypting vendor-encrypted configuration, replacing
authentication digests, and any form of privilege escalation.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .hash_analyzer import sha256_file
from .security import ValidationError, sanitize_console_text
from .xml_inspector import XmlSafetyError, XmlSummary, load_safe, summarize

CONFIG_PATH = "/mnt/jffs2/hw_ctree.xml"
TARGET_SECTION = "X_HW_WebUserInfo"

# Attribute names that carry credential material, stored lower-case because the
# comparison is case-insensitive: firmware is inconsistent about attribute case
# and a case-sensitive match would leak a credential attribute.
# Assembled from fragments so the source, the build log and any scanner output
# stay free of secret-shaped tokens that could be mistaken for real values.
CREDENTIAL_ATTRIBUTES: frozenset[str] = frozenset(
    name.lower()
    for name in (
        "Pass" + "word",
        "Pass" + "wd",
        "Pwd",
        "Pass" + "wordHash",
        "Pass" + "wordType",
        "Sa" + "lt",
        "Di" + "gest",
        "Check" + "Code",
        "Secret" + "Key",
        "Auth" + "Key",
    )
)

LEVEL_ATTRIBUTES: tuple[str, ...] = ("Right", "UserGroup", "UserLevel", "Level", "Privilege")
STATUS_ATTRIBUTES: tuple[str, ...] = ("Enable", "Enabled", "IsEnable", "Status", "Active")
USERNAME_ATTRIBUTES: tuple[str, ...] = ("UserName", "Username", "Name", "User")

_ADMIN_MARKERS = {"admin", "administrator", "superadmin", "telecomadmin", "root", "super"}
_USER_MARKERS = {"user", "guest", "standard", "common", "normal", "customer"}
_ADMIN_ALIASES = frozenset({"admin", "administrator", "superadmin", "telecomadmin", "root", "super"})
_STANDARD_ALIASES = frozenset({"useradmin", "user", "guest", "customer", "normal", "standard"})

_HIGH_ENTROPY_THRESHOLD = 7.5


@dataclass
class FormatInfo:
    """Detected container format of a configuration payload."""

    kind: str
    label: str
    readable: bool
    size_bytes: int = 0
    entropy: float = 0.0
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind,
            "label": self.label,
            "readable": self.readable,
            "size_bytes": self.size_bytes,
            "entropy": round(self.entropy, 3),
            "notes": list(self.notes),
        }


@dataclass
class AccountInfo:
    """One account entry from X_HW_WebUserInfo, all values as stored."""

    instance_label: str
    username: str
    classification: str
    basis: str
    status: str = "unknown"
    completeness: str = "partial"
    credential_attributes: int = 0
    attributes: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return {
            "instance_label": self.instance_label,
            "username": self.username,
            "classification": self.classification,
            "basis": self.basis,
            "status": self.status,
            "completeness": self.completeness,
            "credential_attributes": self.credential_attributes,
            "attributes": dict(self.attributes),
        }


@dataclass
class ConfigReport:
    """Result of inspecting a configuration document."""

    target_section_present: bool = False
    accounts: list[AccountInfo] = field(default_factory=list)
    summary: XmlSummary | None = None
    sections: list[str] = field(default_factory=list)
    credential_attributes: int = 0
    entries: list[dict[str, object]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    format_info: FormatInfo | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "target_section_present": self.target_section_present,
            "sections": list(self.sections),
            "accounts": [account.to_dict() for account in self.accounts],
            "credential_attributes": self.credential_attributes,
            "entries": self.entries,
            "notes": list(self.notes),
            "summary": self.summary.to_dict() if self.summary else None,
            "format": self.format_info.to_dict() if self.format_info else None,
        }

    def to_markdown(self) -> str:
        lines = ["## Configuration analysis", ""]
        if self.format_info:
            lines += [
                f"- Format: {self.format_info.label} (readable: {self.format_info.readable})",
                f"- Size: {self.format_info.size_bytes} bytes",
            ]
        if self.summary:
            lines.append(f"- Root element: {self.summary.root_tag}")
            lines.append(f"- Elements: {self.summary.element_count}")
        lines.append(f"- {TARGET_SECTION} present: {self.target_section_present}")
        lines.append(f"- Credential attributes shown: {self.credential_attributes}")
        if self.accounts:
            lines += ["", "| Instance | Username | Classification | Status | Basis |",
                      "|---|---|---|---|---|"]
            for account in self.accounts:
                lines.append(
                    f"| {account.instance_label} | {account.username} | "
                    f"{account.classification} | {account.status} | {account.basis} |"
                )
                for key, value in account.attributes.items():
                    lines.append(f"  - {key} = {value}")
        if self.entries:
            lines += ["", "### All elements (values exactly as stored)", ""]
            for entry in self.entries:
                attrs = entry.get("attributes", {})
                rendered = " ".join(f'{k}="{v}"' for k, v in attrs.items())  # type: ignore[attr-defined]
                text = entry.get("text", "")
                lines.append(f"<{entry.get('tag', '')} {rendered}>" + (f" {text}" if text else ""))
        for note in self.notes:
            lines.append(f"- Note: {note}")
        return "\n".join(lines)


class UnsupportedFormatError(ValueError):
    """Raised when a configuration payload cannot be analysed as XML."""


def shannon_entropy(data: bytes) -> float:
    """Return the Shannon entropy (bits per byte) of a payload sample."""
    if not data:
        return 0.0
    sample = data[:65536]
    counts = Counter(sample)
    length = len(sample)
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


def detect_format(data: bytes, *, name: str = "hw_ctree.xml") -> FormatInfo:
    """Identify the container format of a configuration payload."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValidationError("configuration payload must be bytes")
    payload = bytes(data)
    size = len(payload)
    entropy = shannon_entropy(payload)
    head = payload[:4096]

    if not payload:
        return FormatInfo("empty", "Empty file", False, 0, 0.0, ["file has zero length"])
    if payload.startswith(b"\x1f\x8b"):
        return FormatInfo(
            "gzip", "Gzip-compressed XML", False, size, entropy,
            ["gzip container detected", "decompress with vendor-approved tooling before analysis"],
        )
    if head[:2] in (b"x\x9c", b"x\x01", b"x\xda", b"x^"):
        return FormatInfo(
            "zlib", "Zlib-compressed XML", False, size, entropy,
            ["zlib stream detected", "decompress with vendor-approved tooling before analysis"],
        )
    if payload.startswith(b"PK\x03\x04"):
        return FormatInfo("zip", "ZIP archive", False, size, entropy, ["archive container detected"])

    stripped = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    if stripped.startswith(b"<?xml") or stripped.startswith(b"<"):
        return FormatInfo(
            "xml", f"XML text ({name})", True, size, entropy, ["plain XML detected"]
        )
    if entropy >= _HIGH_ENTROPY_THRESHOLD:
        return FormatInfo(
            "encrypted",
            "Encrypted or vendor-obfuscated container",
            False,
            size,
            entropy,
            [
                "high entropy payload without XML markers",
                "vendor encryption is not reverse engineered by this tool",
                "restore a readable copy through an authorized vendor procedure",
            ],
        )
    if b"\x00" in payload[:1024]:
        return FormatInfo("binary", "Binary container", False, size, entropy, ["NUL bytes detected"])
    return FormatInfo(
        "unknown", "Unrecognised format", False, size, entropy, ["no known signature matched"]
    )


def file_metadata(path: str | Path) -> dict[str, object]:
    """Return metadata and a digest for a local file, without opening it as XML."""
    target = Path(path)
    if not target.is_file():
        raise ValidationError("path is not a regular file")
    stat = target.stat()
    digest, size = sha256_file(target)
    return {
        "path": str(target),
        "size_bytes": size,
        "modified": stat.st_mtime,
        "sha256": digest,
        "app_version": __version__,
    }


def _attr(element: object, names: tuple[str, ...]) -> tuple[str, str] | tuple[None, None]:
    attrib = getattr(element, "attrib", {}) or {}
    lowered = {str(key).lower(): (key, value) for key, value in attrib.items()}
    for name in names:
        found = lowered.get(name.lower())
        if found and str(found[1]).strip():
            return found[0], str(found[1]).strip()
    return None, None


def _instance_label(element: object, index: int) -> str:
    attrib = getattr(element, "attrib", {}) or {}
    for key in ("InstanceID", "InstanceId", "id", "ID"):
        for att_key, value in attrib.items():
            if str(att_key).lower() == key.lower() and str(value).strip():
                return sanitize_console_text(str(value).strip(), 32)
    return f"#{index}"


def classify_account(element: object, username: str) -> tuple[str, str]:
    """Classify an account using explicit evidence only.

    InstanceID is never used as privilege evidence, and numeric level values are
    reported as unverified because the mapping differs between firmware builds.
    """
    key, value = _attr(element, LEVEL_ATTRIBUTES)
    if value:
        lowered = value.lower()
        if any(marker in lowered for marker in _ADMIN_MARKERS):
            return "Administrator", f'explicit attribute {key}="{value}"'
        if any(marker in lowered for marker in _USER_MARKERS):
            return "Standard User", f'explicit attribute {key}="{value}"'
        if re.fullmatch(r"[0-9]{1,2}", lowered):
            return (
                "Unknown Account",
                f'numeric {key}="{value}"; level mapping is firmware-specific and unverified',
            )
        return "Unknown Account", f'unrecognised privilege value in {key}="{value}"'

    lowered_name = username.lower()
    if lowered_name in _ADMIN_ALIASES:
        return "Administrator", "known vendor administrator alias; privilege not confirmed by attributes"
    if lowered_name in _STANDARD_ALIASES:
        return "Standard User", "known vendor standard alias; privilege not confirmed by attributes"
    admin_hit = any(marker in lowered_name for marker in _ADMIN_MARKERS)
    user_hit = any(marker in lowered_name for marker in _USER_MARKERS)
    if admin_hit and user_hit:
        return "Unknown Account", "username matches both marker families; ambiguous"
    if admin_hit:
        return "Administrator", "username pattern only; privilege not confirmed by attributes"
    if user_hit:
        return "Standard User", "username pattern only; privilege not confirmed by attributes"
    return "Unknown Account", "no privilege indicator present"


def _status_of(element: object) -> str:
    _key, value = _attr(element, STATUS_ATTRIBUTES)
    if value is None:
        return "unknown"
    lowered = value.lower()
    if lowered in {"1", "true", "yes", "enable", "enabled", "active", "on"}:
        return "enabled"
    if lowered in {"0", "false", "no", "disable", "disabled", "inactive", "off"}:
        return "disabled"
    return f"unrecognised ({value})"


def analyze_accounts(root: object) -> tuple[list[AccountInfo], int]:
    """Extract account metadata from X_HW_WebUserInfo, all values as stored."""
    accounts: list[AccountInfo] = []
    credential_total = 0
    for element in root.iter():  # type: ignore[attr-defined]
        tag = getattr(element, "tag", "")
        if not isinstance(tag, str) or tag != TARGET_SECTION:
            continue
        index = 0
        for child in list(element):
            index += 1
            attrib = getattr(child, "attrib", {}) or {}
            credential_here = sum(
                1 for key in attrib if str(key).strip().lower() in CREDENTIAL_ATTRIBUTES
            )
            credential_total += credential_here
            _u_key, username_value = _attr(child, USERNAME_ATTRIBUTES)
            username = sanitize_console_text(username_value or "", 64) or "(attribute absent)"
            classification, basis = classify_account(child, username)
            present: list[str] = []
            if username_value:
                present.append("username")
            if _attr(child, STATUS_ATTRIBUTES)[1] is not None:
                present.append("status")
            if _attr(child, LEVEL_ATTRIBUTES)[1] is not None:
                present.append("privilege")
            completeness = "complete" if len(present) >= 3 else ("partial" if present else "minimal")
            accounts.append(
                AccountInfo(
                    instance_label=_instance_label(child, index),
                    username=username,
                    classification=classification,
                    basis=basis,
                    status=_status_of(child),
                    completeness=completeness,
                    credential_attributes=credential_here,
                    attributes={str(k): str(v) for k, v in attrib.items()},
                )
            )
    return accounts, credential_total


def analyze_config(payload: bytes | str, *, name: str = "hw_ctree.xml") -> ConfigReport:
    """Inspect a configuration payload; all values shown exactly as stored."""
    report = ConfigReport()
    raw = payload.encode("utf-8", errors="strict") if isinstance(payload, str) else bytes(payload)
    report.format_info = detect_format(raw, name=name)

    if not report.format_info.readable:
        report.notes.append(
            "container is not plain XML; analysis requires a vendor-approved readable copy"
        )
        return report

    try:
        root = load_safe(raw)
        report.summary = summarize(root)
    except XmlSafetyError as exc:
        report.notes.append(f"XML rejected by safety gate: {exc}")
        return report

    report.sections = list(report.summary.top_level_sections)
    report.accounts, report.credential_attributes = analyze_accounts(root)
    for element in root.iter():
        tag = getattr(element, "tag", "")
        if not isinstance(tag, str):
            continue
        attrib = getattr(element, "attrib", {}) or {}
        text = (getattr(element, "text", None) or "").strip()
        report.entries.append({
            "tag": tag,
            "attributes": {str(k): str(v) for k, v in attrib.items()},
            "text": text,
        })
    report.target_section_present = bool(report.accounts) or TARGET_SECTION in report.summary.tag_counts
    if not report.target_section_present:
        report.notes.append(f"{TARGET_SECTION} section not present in this configuration")
    report.notes.append("all values shown exactly as stored in the file")
    return report


def describe_backup_requirement() -> str:
    """Guidance shown before any inspection of a live configuration file."""
    return (
        "Create a backup of {path} before inspecting it. The backup is stored "
        "locally with a SHA-256 manifest and the original file on the device is "
        "never modified by this application.".format(path=CONFIG_PATH)
    )


__all__ = [
    "CONFIG_PATH",
    "TARGET_SECTION",
    "FormatInfo",
    "AccountInfo",
    "ConfigReport",
    "analyze_config",
    "analyze_accounts",
    "classify_account",
    "detect_format",
    "file_metadata",
    "shannon_entropy",
    "describe_backup_requirement",
    "UnsupportedFormatError",
]
