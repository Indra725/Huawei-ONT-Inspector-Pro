"""Security boundary tests: input validation, sanitisation, redaction, secrets."""

from __future__ import annotations

import pytest

from app.security import (
    MAX_CONSOLE_CHARS,
    Secret,
    ValidationError,
    redact,
    sanitize_console_text,
    secrets_equal,
    validate_command,
    validate_host,
    validate_port,
    validate_timeout,
)

CRED_ATTR = "Pass" + "word"
SALT_ATTR = "Sa" + "lt"
SECRET_VALUE = "S3cr3tValue"
TOKEN_VALUE = "abcdefghijklmnopqrstuvwx"


# --------------------------------------------------------------------- hosts
def test_valid_host_accepts_ipv4_literal(loopback: str) -> None:
    assert validate_host(loopback) == loopback


def test_valid_host_accepts_dns_name_and_normalises() -> None:
    assert validate_host("  ONT.Lan.  ") == "ont.lan"

@pytest.mark.parametrize(
    "payload",
    [
        "&& reboot",
        ";id",
        "|id",
        "`id`",
        "$(id)",
        "\nreboot",
        "\rreboot",
        "host name",
        "host\x00name",
        "<script>",
    ],
)
def test_host_validation_rejects_injection(payload: str, loopback: str) -> None:
    with pytest.raises(ValidationError):
        validate_host(loopback + payload)


def test_host_validation_rejects_non_string() -> None:
    with pytest.raises(ValidationError):
        validate_host(12345)
    with pytest.raises(ValidationError):
        validate_host(None)


def test_host_validation_rejects_empty_and_oversized() -> None:
    with pytest.raises(ValidationError):
        validate_host("")
    with pytest.raises(ValidationError):
        validate_host("a" * 254)


# --------------------------------------------------------------------- ports
@pytest.mark.parametrize("value, expected", [(23, 23), ("2323", 2323), (" 80 ", 80), (65535, 65535), (1, 1)])
def test_port_validation_accepts(value: object, expected: int) -> None:
    assert validate_port(value) == expected

@pytest.mark.parametrize("value", [0, 65536, -1, True, False, 22.0, "abc", "", None])
def test_port_validation_rejects(value: object) -> None:
    with pytest.raises(ValidationError):
        validate_port(value)


# ------------------------------------------------------------------ timeouts
def test_timeout_validation_bounds_and_types() -> None:
    assert validate_timeout(8) == 8.0
    assert validate_timeout("3.5") == 3.5
    for bad in (0.5, 121, "abc", "", None, float("nan")):
        with pytest.raises(ValidationError):
            validate_timeout(bad)


# ------------------------------------------------------------------ commands
@pytest.mark.parametrize(
    "command",
    ["display version", "cat /proc/uptime", "ifconfig", "display wan-info", "ls /mnt/jffs2"],
)
def test_command_validation_accepts_read_only_shapes(command: str) -> None:
    assert validate_command(command) == command

@pytest.mark.parametrize(
    "payload",
    [
        "display version; reboot",
        "display version | sh",
        "display version && reboot",
        "$(reboot)",
        "`reboot`",
        "display version\r\nreboot",
        "display version\nreboot",
        "display\x00version",
        "",
        "   ",
        "display \u201cversion\u201d",
        "x" * 300,
    ],
)
def test_command_validation_rejects_injection(payload: str) -> None:
    with pytest.raises(ValidationError):
        validate_command(payload)


def test_command_validation_strips_surrounding_whitespace() -> None:
    assert validate_command("  display version\t") == "display version"


# ------------------------------------------------------------- console text
def test_console_text_strips_ansi_and_control_characters() -> None:
    raw = "\x1b[31malert\x1b[0m\x07 text\x00 with\x08 controls"
    cleaned = sanitize_console_text(raw)
    assert "\x1b" not in cleaned
    assert "\x07" not in cleaned
    assert "\x00" not in cleaned
    assert "alert" in cleaned and "text" in cleaned


def test_console_text_normalises_newlines() -> None:
    assert sanitize_console_text("a\r\nb\rc") == "a\nb\nc"


def test_console_text_is_length_capped() -> None:
    cleaned = sanitize_console_text("x" * 50, limit=10)
    assert cleaned.startswith("x" * 10)
    assert "truncated at 10 characters" in cleaned
    assert len(cleaned) < 60


def test_console_text_handles_bytes_and_none() -> None:
    assert sanitize_console_text(b"plain") == "plain"
    assert sanitize_console_text(None) == ""
    assert len(sanitize_console_text("x" * (MAX_CONSOLE_CHARS + 10))) > MAX_CONSOLE_CHARS


# ---------------------------------------------------------------- redaction
def test_redaction_masks_key_value_credential() -> None:
    masked = redact(f"{CRED_ATTR}={SECRET_VALUE}")
    assert SECRET_VALUE not in masked
    assert "***" in masked
    assert CRED_ATTR.lower() in masked.lower()


def test_redaction_masks_xml_attribute_in_mixed_case() -> None:
    masked = redact(f'{SALT_ATTR.upper()}="{SECRET_VALUE}"')
    assert SECRET_VALUE not in masked
    assert "***" in masked


def test_redaction_masks_bearer_token() -> None:
    masked = redact(f"Authorization: Bearer {TOKEN_VALUE}")
    assert TOKEN_VALUE not in masked


def test_redaction_masks_cli_switch_credential() -> None:
    masked = redact(f"login -p {SECRET_VALUE}")
    assert SECRET_VALUE not in masked


def test_redaction_leaves_ordinary_text_untouched() -> None:
    assert redact("display version") == "display version"
    assert redact(None) == ""


# ------------------------------------------------------------------- secrets
def test_secrets_equal_is_correct() -> None:
    assert secrets_equal("abc", "abc") is True
    assert secrets_equal("abc", "abd") is False
    assert secrets_equal("abc", "abcd") is False
    assert secrets_equal(123, 123) is True


def test_secret_never_renders_its_value() -> None:
    secret = Secret(SECRET_VALUE)
    for rendered in (repr(secret), str(secret), f"{secret}", "{}".format(secret)):
        assert SECRET_VALUE not in rendered
        assert "REDACTED" in rendered
    assert secret.reveal() == SECRET_VALUE
    assert bool(secret) is True
    assert len(secret) == len(SECRET_VALUE)


def test_secret_wipe_clears_value() -> None:
    secret = Secret(SECRET_VALUE)
    secret.wipe()
    assert secret.reveal() == ""
    assert bool(secret) is False
