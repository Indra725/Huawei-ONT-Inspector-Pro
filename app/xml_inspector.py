"""Hardened XML reader for ONT configuration files.

Threats handled here:
  * XXE / SSRF via external entities or DTDs -> rejected before parsing.
  * Billion-laughs style entity expansion -> rejected (entities are refused).
  * Memory exhaustion via oversized or deeply nested documents -> capped.
  * Parser differences between implementations -> only the stdlib ElementTree
    parser is used, and only after the document passed the safety gate.

This module never attempts to decrypt or decompress vendor-protected
configurations; unsupported formats are reported, not forced.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

MAX_XML_BYTES = 8 * 1024 * 1024
MAX_XML_DEPTH = 64
MAX_XML_ELEMENTS = 200_000

_DANGEROUS_TOKENS = ("<!DOCTYPE", "<!ENTITY", "<!ELEMENT", "SYSTEM", "XINCLUDE")


class XmlSafetyError(ValueError):
    """Raised when a document is rejected by the safety gate."""


@dataclass
class XmlSummary:
    """Structural description of a document that was safe to parse."""

    root_tag: str = ""
    element_count: int = 0
    max_depth: int = 0
    tag_counts: dict[str, int] = field(default_factory=dict)
    top_level_sections: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "root_tag": self.root_tag,
            "element_count": self.element_count,
            "max_depth": self.max_depth,
            "tag_counts": dict(sorted(self.tag_counts.items(), key=lambda kv: -kv[1])[:40]),
            "top_level_sections": list(self.top_level_sections),
        }


def _reject_dangerous_constructs(payload: bytes) -> None:
    upper = payload.upper()
    for token in _DANGEROUS_TOKENS:
        if token.encode() in upper:
            # SYSTEM appears in legitimate ONT configs only as a model name, so it
            # is only rejected when paired with a DOCTYPE declaration.
            if token == "SYSTEM" and b"<!DOCTYPE" not in upper:
                continue
            raise XmlSafetyError(f"document rejected: contains forbidden construct {token!r}")


def load_safe(payload: bytes | str) -> ET.Element:
    """Parse an XML document after validating it against the safety gate."""
    if isinstance(payload, str):
        raw = payload.encode("utf-8", errors="strict")
    else:
        raw = bytes(payload)

    if not raw:
        raise XmlSafetyError("document is empty")
    if len(raw) > MAX_XML_BYTES:
        raise XmlSafetyError(f"document exceeds {MAX_XML_BYTES} bytes")
    _reject_dangerous_constructs(raw)

    try:
        parser = ET.XMLParser()
        # ElementTree does not resolve external entities, and DOCTYPE/ENTITY are
        # already refused above, so this remains a pure tree build.
        root = ET.fromstring(raw, parser=parser)
    except ET.ParseError as exc:
        raise XmlSafetyError(f"malformed XML: {exc}") from exc
    return root


def summarize(root: ET.Element) -> XmlSummary:
    """Walk the tree iteratively, enforcing depth and element caps."""
    summary = XmlSummary(root_tag=root.tag if isinstance(root.tag, str) else "")
    stack: list[tuple[ET.Element, int]] = [(root, 1)]
    seen = 0
    while stack:
        element, depth = stack.pop()
        seen += 1
        if seen > MAX_XML_ELEMENTS:
            raise XmlSafetyError(f"document exceeds {MAX_XML_ELEMENTS} elements")
        if depth > MAX_XML_DEPTH:
            raise XmlSafetyError(f"document nesting exceeds {MAX_XML_DEPTH} levels")
        summary.element_count = seen
        summary.max_depth = max(summary.max_depth, depth)
        tag = element.tag if isinstance(element.tag, str) else ""
        if tag:
            summary.tag_counts[tag] = summary.tag_counts.get(tag, 0) + 1
            if depth == 2:
                summary.top_level_sections.append(tag)
        for child in list(element):
            stack.append((child, depth + 1))
    summary.top_level_sections = sorted(set(summary.top_level_sections))[:64]
    return summary


def find_sections(root: ET.Element, *names: str) -> list[ET.Element]:
    """Return every element whose tag matches one of `names` (exact match)."""
    wanted = {name for name in names if name}
    matches: list[ET.Element] = []
    for element in root.iter():
        if isinstance(element.tag, str) and element.tag in wanted:
            matches.append(element)
    return matches


def iter_children(element: ET.Element) -> list[ET.Element]:
    """Return the direct children of an element as a list."""
    return list(element)


__all__ = [
    "load_safe",
    "summarize",
    "find_sections",
    "iter_children",
    "XmlSummary",
    "XmlSafetyError",
    "MAX_XML_BYTES",
    "MAX_XML_DEPTH",
]
