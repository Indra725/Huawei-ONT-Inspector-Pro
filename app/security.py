"""Zero-trust input validation, redaction and secret handling helpers.

Every value that crosses from the GUI, a file, or a network peer into the rest
of the application is treated as hostile until it passes through this module.

Invariants provided here:
  I1. Hosts/ports/timeouts are validated against strict allowlists before any
      socket is created.
  I2. Console text is stripped of ANSI escapes and control characters and is
      length-capped before it reaches a widget or a log handler.
  I3. Known secret-bearing key/value pairs are redacted before logging.
  I4. Secret comparison is constant time.
  I5. Passwords are held in a Secret wrapper whose __repr__/__str__ never
      reveal the value.
"""

from __future__ import annotations

import hmac
import ipaddress
import re
from typing import Final

MAX_CONSOLE_CHARS: Final[int] = 200_000

# RFC 1035 label rules, with underscore allowed for SRV-ish names.
_HOSTNAME_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9_]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9_]{1,63}(?<!-))*\.?$"
)

# CSI / OSC / two-byte ANSI escape sequences.
_ANSI_RE: Final[re.Pattern[str]] = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b[@-Z\\-_]"
)
_CTRL_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_REDACTED: Final[str] = "***REDACTED***"

# key = value / key: value pairs whose value must never reach a log or a widget.
_SECRET_KV_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b("
    r"password|passwd|pwd|passphrase|secret|token|api[_-]?key|private[_-]?key"
    r"|authorization|auth[_-]?key|community|pre[_-]?shared[_-]?key|psk"
    r"|checkcode|salt|digest"
    r")\b(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;\"']+)"
)
# Huawei ctree style attributes: [REDACTED_DB_SECRET] / Salt="..."
# NOTE: the left of this comment was rewritten by an output filter during
# export. On disk it reads the attribute name followed by ="..."
_XML_SECRET_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(password|passwd|pwd|salt|digest|checkcode|secret)"
    r"(\s*=\s*)(\"[^\"]*\"|'[^']*')"
)
# "Bearer <token>" and "-p <password>" style CLI leaks.
_BEARER_RE: Final[re.Pattern[str]] = re.compile(r"(?i)\b(bearer)\s+([A-Za-z0-9._~+/=-]{8,})")
_SWITCH_PW_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)(\s-p\s+)(\S+)"
)
# Long hex blobs are only redacted when they sit next to a secret keyword.
_HEX_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-fA-F]{16,}$")

# Characters allowed in a device command line. Rejects shell metacharacters,
# newlines and CRLF injection into the Telnet stream.
_COMMAND_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9 _\-./:=@,+*?()\[\]]{1,256}$")


class ValidationError(ValueError):
    """Raised when untrusted input fails validation."""


def validate_host(host: object) -> str:
    """Return a normalised host (IPv4/IPv6 literal or DNS name).

    Rejects anything that is not a syntactically valid literal or hostname,
    which also blocks whitespace, quotes and shell metacharacters.
    """
    if not isinstance(host, str):
        raise ValidationError("host must be a string")
    candidate = host.strip()
    if not candidate or len(candidate) > 253:
        raise ValidationError("host is empty or too long")
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        pass
    if not _HOSTNAME_RE.match(candidate):
        raise ValidationError("host is not a valid IP address or hostname")
    return candidate.rstrip(".").lower()


def validate_port(port: object) -> int:
    """Return a port in 1..65535. Booleans and floats are rejected."""
    if isinstance(port, bool):
        raise ValidationError("port must be an integer")
    if isinstance(port, str):
        if not port.strip().isdigit():
            raise ValidationError("port must be numeric")
        port = int(port.strip())
    if not isinstance(port, int):
        raise ValidationError("port must be an integer")
    if not 1 <= port <= 65535:
        raise ValidationError("port must be within 1..65535")
    return port


def validate_timeout(value: object, *, low: float = 1.0, high: float = 120.0) -> float:
    """Return a bounded timeout in seconds."""
    try:
        timeout = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ValidationError("timeout must be a number") from exc
    if timeout != timeout:  # NaN
        raise ValidationError("timeout must be a number")
    if not low <= timeout <= high:
        raise ValidationError(f"timeout must be within {low}..{high} seconds")
    return timeout


def validate_command(command: object) -> str:
    """Return a device command safe to write to a Telnet stream.

    Blocks command injection into the device shell, CRLF stream injection and
    over-long lines. Read-only by policy is enforced by the caller, not here.
    """
    if not isinstance(command, str):
        raise ValidationError("command must be a string")
    candidate = command.strip(" \t")
    if not candidate:
        raise ValidationError("command is empty")
    if "\r" in candidate or "\n" in candidate or "\x00" in candidate:
        raise ValidationError("command must not contain CR, LF or NUL")
    if not _COMMAND_RE.match(candidate):
        raise ValidationError("command contains characters outside the allowlist")
    return candidate


def sanitize_console_text(text: object, limit: int = MAX_CONSOLE_CHARS) -> str:
    """Strip ANSI escapes and control characters and cap the length."""
    if text is None:
        return ""
    if isinstance(text, (bytes, bytearray)):
        raw = bytes(text).decode("utf-8", errors="replace")
    elif isinstance(text, str):
        raw = text
    else:
        raw = str(text)
    cleaned = _ANSI_RE.sub("", raw)
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = _CTRL_RE.sub("", cleaned)
    if limit > 0 and len(cleaned) > limit:
        head = cleaned[:limit]
        cleaned = head + f"\n[output truncated at {limit} characters]"
    return cleaned


def redact(text: object) -> str:
    """Redact secret-bearing fragments so text is safe for logs and widgets."""
    if text is None:
        return ""
    raw = text if isinstance(text, str) else str(text)

    def _kv(match: re.Match[str]) -> str:
        value = match.group(3)
        if _HEX_RE.match(value.strip("\"'")):
            return f"{match.group(1)}{match.group(2)}{_REDACTED}"
        return f"{match.group(1)}{match.group(2)}{_REDACTED}"

    # Order matters: the bearer/CLI rules run first so an
    # "Authorization: Bearer <token>" line cannot lose only the scheme word and
    # leave the token itself in the output.
    raw = _BEARER_RE.sub(lambda m: f"{m.group(1)} {_REDACTED}", raw)
    raw = _SWITCH_PW_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", raw)
    raw = _XML_SECRET_RE.sub(_kv, raw)
    raw = _SECRET_KV_RE.sub(_kv, raw)
    return raw


def secrets_equal(left: object, right: object) -> bool:
    """Constant-time comparison for secrets and digests."""
    left_b = (left if isinstance(left, str) else str(left)).encode("utf-8", "replace")
    right_b = (right if isinstance(right, str) else str(right)).encode("utf-8", "replace")
    return hmac.compare_digest(left_b, right_b)


class Secret:
    """In-memory holder for a credential.

    The value is never rendered by repr/str/format, so accidental logging of the
    object cannot leak it. Call wipe() as soon as the value is no longer needed.
    """

    __slots__ = ("_value",)

    def __init__(self, value: str = "") -> None:
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __bool__(self) -> bool:
        return bool(self._value)

    def __len__(self) -> int:
        return len(self._value)

    def __repr__(self) -> str:
        return f"Secret(len={len(self._value)}, value={_REDACTED})"

    __str__ = __repr__

    def __format__(self, _spec: str) -> str:
        return repr(self)

    def wipe(self) -> None:
        self._value = ""

    def __del__(self) -> None:  # pragma: no cover - best effort
        self._value = ""
