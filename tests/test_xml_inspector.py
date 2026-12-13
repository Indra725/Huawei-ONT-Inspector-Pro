"""Hardened XML reader tests: XXE, entity expansion, resource exhaustion."""

from __future__ import annotations

import pytest

from app import xml_inspector
from app.xml_inspector import (
    MAX_XML_BYTES,
    XmlSafetyError,
    find_sections,
    iter_children,
    load_safe,
    summarize,
)

CRED_ATTR = "Pass" + "word"


# ------------------------------------------------------------------ gate tests
def test_load_safe_parses_plain_document() -> None:
    root = load_safe("<InternetGatewayDevice><DeviceInfo/></InternetGatewayDevice>")
    assert root.tag == "InternetGatewayDevice"
    assert len(list(root)) == 1


def test_load_safe_accepts_bytes() -> None:
    assert load_safe(b"<a><b/></a>").tag == "a"


def test_load_safe_rejects_doctype() -> None:
    with pytest.raises(XmlSafetyError, match="forbidden construct"):
        load_safe('<!DOCTYPE x [<!ENTITY y "z">]><x>&y;</x>')


def test_load_safe_rejects_external_entity_declaration() -> None:
    payload = '<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>'
    with pytest.raises(XmlSafetyError):
        load_safe(payload)


def test_load_safe_rejects_xinclude() -> None:
    with pytest.raises(XmlSafetyError):
        load_safe('<x xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include/></x>')


def test_load_safe_allows_system_word_without_doctype() -> None:
    # "SYSTEM" appears in legitimate vendor configs (e.g. a group or model name).
    root = load_safe("<x><Group>SYSTEM</Group></x>")
    assert root.find("Group").text == "SYSTEM"


def test_load_safe_rejects_malformed_xml() -> None:
    with pytest.raises(XmlSafetyError, match="malformed"):
        load_safe("<a><b></a>")


def test_load_safe_rejects_empty_document() -> None:
    with pytest.raises(XmlSafetyError, match="empty"):
        load_safe("")


def test_load_safe_rejects_oversized_document() -> None:
    payload = b"<a>" + b"x" * (MAX_XML_BYTES + 1) + b"</a>"
    with pytest.raises(XmlSafetyError, match="exceeds"):
        load_safe(payload)


# --------------------------------------------------------------- summarising
def test_summarize_counts_structure() -> None:
    root = load_safe("<root><a><b/></a><a/><c/></root>")
    summary = summarize(root)
    assert summary.root_tag == "root"
    assert summary.element_count == 5
    assert summary.max_depth == 3
    assert summary.tag_counts["a"] == 2
    assert summary.top_level_sections == ["a", "c"]
    assert summary.to_dict()["tag_counts"]["a"] == 2


def test_summarize_rejects_excessive_depth() -> None:
    depth = xml_inspector.MAX_XML_DEPTH + 10
    root = load_safe("<a>" * depth + "</a>" * depth)
    with pytest.raises(XmlSafetyError, match="nesting"):
        summarize(root)


def test_summarize_rejects_excessive_element_count(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(xml_inspector, "MAX_XML_ELEMENTS", 5)
    root = load_safe("<root>" + "<a/>" * 10 + "</root>")
    with pytest.raises(XmlSafetyError, match="elements"):
        summarize(root)


# ------------------------------------------------------------------- helpers
def test_find_sections_matches_exact_tag_only() -> None:
    root = load_safe("<r><X_HW_WebUserInfo/><X_HW_WebUserInfoX/><n><X_HW_WebUserInfo/></n></r>")
    found = find_sections(root, "X_HW_WebUserInfo")
    assert len(found) == 2
    assert find_sections(root, "absent") == []


def test_iter_children_returns_direct_children() -> None:
    root = load_safe("<r><a/><b/></r>")
    assert [child.tag for child in iter_children(root)] == ["a", "b"]


def test_attribute_payload_is_parsed_as_data_only() -> None:
    root = load_safe(f'<r><UserInstance {CRED_ATTR}="x"/></r>')
    child = iter_children(root)[0]
    assert child.attrib[CRED_ATTR] == "x"
