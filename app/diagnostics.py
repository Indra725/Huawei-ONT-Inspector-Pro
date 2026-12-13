"""Read-only ONT diagnostics and the guided access-recovery workflow.

Every field carries an explicit status so the GUI can distinguish an observed
value from an absent one:

    AVAILABLE    the device emitted the value and it was parsed
    UNAVAILABLE  the device answered but the value was absent
    NOT TESTED   the check was not executed (no session, or unsupported)
    FAILED       the check ran and did not meet its criterion

Nothing in this module writes to a device. Recovery guidance stops at
diagnosis and points to ISP/vendor procedures for administrative access.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

from .security import sanitize_console_text, validate_host, validate_port, ValidationError
from .telnet_manager import probe_tcp

AVAILABLE = "AVAILABLE"
UNAVAILABLE = "UNAVAILABLE"
NOT_TESTED = "NOT TESTED"
FAILED = "FAILED"
PASSED = "PASSED"
PENDING = "PENDING"

_RX_POWER_RE = re.compile(r"(?i)\b(?:rx|receive)\s*(?:optical\s*)?(?:power)?\s*[:=]?\s*(-?\d+(?:\.\d+)?)\s*dBm")
_TX_POWER_RE = re.compile(r"(?i)\b(?:tx|transmit)\s*(?:optical\s*)?(?:power)?\s*[:=]?\s*(-?\d+(?:\.\d+)?)\s*dBm")
_OPTICAL_STATE_RE = re.compile(r"(?i)\b(?:optical\s*(?:module\s*)?(?:state|status)|LOS)\s*[:=]?\s*(\S[^\r\n]*)")
_WAN_IP_RE = re.compile(r"(?i)\b(?:wan\s*)?ip\s*(?:address)?\s*[:=]?\s*(\d{1,3}(?:\.\d{1,3}){3})")
_WAN_PROTO_RE = re.compile(r"(?i)\b(?:mode|proto(?:col)?|type)\s*[:=]?\s*(pppoe|dhcp|static|bridge)\b")
_PPPOE_STATE_RE = re.compile(r"(?i)\bppp(?:oe)?\s*(?:connection\s*)?(?:status|state)\s*[:=]?\s*(\S[^\r\n]*)")
_PPPOE_IP_RE = re.compile(r"(?i)\bppp\w*\s*(?:ip)?\s*[:=]?\s*(\d{1,3}(?:\.\d{1,3}){3})")
_UPTIME_RE = re.compile(r"(?i)\b(?:uptime|up\s*time)\b\s*[:=]?\s*([^\r\n]+)")
_IFACE_RE = re.compile(r"(?i)^\s*((?:LAN|WAN|ETH|GE|VEIP|PPP|XPON)[A-Za-z0-9_.\-/]*)\s+\S")
_LINK_STATE_RE = re.compile(r"(?i)\b(up|down|connected|disconnected|link\s*up|link\s*down)\b")


@dataclass
class DiagnosticField:
    """One diagnostic data point with its verification status."""

    name: str
    value: str
    status: str = AVAILABLE
    source: str = ""

    def to_dict(self) -> dict[str, object]:
        return {"name": self.name, "value": self.value, "status": self.status, "source": self.source}


def _first(pattern: re.Pattern[str], text: str) -> str | None:
    match = pattern.search(text)
    if not match:
        return None
    return sanitize_console_text(match.group(1), 120).strip() or None


def merge_outputs(outputs: dict[str, str]) -> str:
    """Flatten command outputs into one searchable corpus."""
    parts: list[str] = []
    for command, output in outputs.items():
        cleaned = sanitize_console_text(output, 200_000)
        if cleaned.strip():
            parts.append(f"# {command}\n{cleaned}")
    return "\n".join(parts)


def parse_optical(text: str) -> list[DiagnosticField]:
    """Parse RX/TX optical power and module state."""
    fields: list[DiagnosticField] = []
    rx = _first(_RX_POWER_RE, text)
    tx = _first(_TX_POWER_RE, text)
    state = _first(_OPTICAL_STATE_RE, text)
    fields.append(
        DiagnosticField("RX optical power", f"{rx} dBm" if rx else "", AVAILABLE if rx else UNAVAILABLE,
                        "optical" if rx else "")
    )
    fields.append(
        DiagnosticField("TX optical power", f"{tx} dBm" if tx else "", AVAILABLE if tx else UNAVAILABLE,
                        "optical" if tx else "")
    )
    fields.append(
        DiagnosticField("Optical module state", state or "", AVAILABLE if state else UNAVAILABLE,
                        "optical" if state else "")
    )
    return fields


def parse_wan(text: str) -> list[DiagnosticField]:
    """Parse WAN addressing and encapsulation."""
    ip = _first(_WAN_IP_RE, text)
    proto = _first(_WAN_PROTO_RE, text)
    return [
        DiagnosticField("WAN IP address", ip or "", AVAILABLE if ip else UNAVAILABLE, "wan" if ip else ""),
        DiagnosticField("WAN mode", (proto or "").upper(), AVAILABLE if proto else UNAVAILABLE,
                        "wan" if proto else ""),
    ]


def parse_pppoe(text: str) -> list[DiagnosticField]:
    """Parse PPPoE state and assigned address."""
    state = _first(_PPPOE_STATE_RE, text)
    ip = _first(_PPPOE_IP_RE, text)
    return [
        DiagnosticField("PPPoE state", state or "", AVAILABLE if state else UNAVAILABLE,
                        "pppoe" if state else ""),
        DiagnosticField("PPPoE address", ip or "", AVAILABLE if ip else UNAVAILABLE,
                        "pppoe" if ip else ""),
    ]


def parse_uptime(text: str) -> list[DiagnosticField]:
    """Parse system uptime."""
    value = _first(_UPTIME_RE, text)
    return [DiagnosticField("Uptime", value or "", AVAILABLE if value else UNAVAILABLE,
                            "uptime" if value else "")]


def parse_interfaces(text: str) -> list[DiagnosticField]:
    """Parse interface names and their link state when present."""
    fields: list[DiagnosticField] = []
    seen: set[str] = set()
    for line in text.splitlines():
        match = _IFACE_RE.match(line)
        if not match:
            continue
        name = match.group(1)
        if name in seen:
            continue
        seen.add(name)
        link = _LINK_STATE_RE.search(line)
        value = line.strip()[:160]
        fields.append(
            DiagnosticField(
                f"Interface {name}",
                value,
                AVAILABLE if link else UNAVAILABLE,
                "interfaces",
            )
        )
        if len(fields) >= 32:
            break
    return fields


def collect(outputs: dict[str, str]) -> list[DiagnosticField]:
    """Run every parser over the collected command output and merge results."""
    text = merge_outputs(outputs)
    if not text.strip():
        return [
            DiagnosticField("Device output", "no diagnostics were collected", NOT_TESTED, "")
        ]
    fields: list[DiagnosticField] = []
    for parser in (parse_optical, parse_wan, parse_pppoe, parse_uptime, parse_interfaces):
        fields.extend(parser(text))
    return fields


@dataclass
class RecoveryStep:
    """One step of the guided access-recovery workflow."""

    number: int
    title: str
    detail: str
    status: str = NOT_TESTED
    evidence: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "number": self.number,
            "title": self.title,
            "detail": self.detail,
            "status": self.status,
            "evidence": self.evidence,
        }


def run_recovery(
    host: str,
    *,
    web_port: int = 80,
    telnet_port: int = 23,
    timeout: float = 3.0,
    credential_probe: object | None = None,
) -> list[RecoveryStep]:
    """Execute the non-destructive recovery checks.

    `credential_probe` is an optional zero-argument callable returning
    (bool, str). It is expected to perform an *authorized* login attempt with
    operator-supplied credentials; this module never guesses credentials.
    """
    steps: list[RecoveryStep] = []

    try:
        safe_host = validate_host(host)
        steps.append(
            RecoveryStep(1, "Verify target address",
                         "The management address must be a valid IPv4/IPv6 literal or hostname.",
                         PASSED, safe_host)
        )
    except ValidationError as exc:
        steps.append(
            RecoveryStep(1, "Verify target address",
                         "Correct the management address before continuing.", FAILED, str(exc))
        )
        return steps

    steps.append(
        RecoveryStep(
            2, "Verify physical connectivity",
            "Confirm the PC is on the ONT LAN, the link LED is up, and the NIC has an address "
            "inside the ONT management subnet.",
            NOT_TESTED,
            "manual verification required",
        )
    )

    for number, title, port, hint in (
        (3, "Test Web UI accessibility", web_port, "http/https management port"),
        (4, "Test Telnet management port", telnet_port, "telnet management port"),
    ):
        try:
            safe_port = validate_port(port)
        except ValidationError as exc:
            steps.append(RecoveryStep(number, title, hint, FAILED, str(exc)))
            continue
        reachable, message = probe_tcp(safe_host, safe_port, timeout)
        steps.append(
            RecoveryStep(
                number,
                title,
                f"TCP reachability check on port {safe_port} ({hint}).",
                PASSED if reachable else FAILED,
                message,
            )
        )

    if callable(credential_probe):
        try:
            ok, message = credential_probe()  # type: ignore[misc]
            steps.append(
                RecoveryStep(5, "Test authorized management credentials",
                             "Login attempted once with operator-supplied credentials.",
                             PASSED if ok else FAILED, str(message))
            )
        except Exception as exc:  # noqa: BLE001 - surfaced to the operator
            steps.append(
                RecoveryStep(5, "Test authorized management credentials",
                             "Login attempt failed with an error.", FAILED, str(exc))
            )
    else:
        steps.append(
            RecoveryStep(5, "Test authorized management credentials",
                         "Provide authorized credentials in the Telnet Manager to enable this check.",
                         NOT_TESTED, "no credential probe configured")
        )

    steps.append(
        RecoveryStep(
            6, "Identify available management permissions",
            "Connect with authorized credentials and read the reported prompt. The application "
            "reports the privilege level the device grants and never attempts to raise it.",
            NOT_TESTED,
            "requires an authenticated session",
        )
    )
    steps.append(
        RecoveryStep(
            7, "Generate diagnostic report",
            "Export this report and hand it to your ISP or vendor support together with the "
            "device serial number.",
            NOT_TESTED,
            "report generation is available in the Diagnostics page",
        )
    )
    steps.append(
        RecoveryStep(
            8, "Request administrator recovery through supported channels",
            "Administrative access that was not provisioned for you requires the ISP or the "
            "vendor. This application does not bypass authentication, replace credential "
            "digests, or escalate privileges.",
            NOT_TESTED,
            "vendor/ISP procedure",
        )
    )
    return steps


def render_report(
    title: str,
    sections: dict[str, object],
    *,
    operator_note: str = "",
) -> str:
    """Render a plain Markdown diagnostic report."""
    lines = [f"# {title}", "", f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}", ""]
    for name, payload in sections.items():
        lines.append(f"## {name}")
        lines.append("")
        if isinstance(payload, dict):
            for key, value in payload.items():
                lines.append(f"- {key}: {value if value not in (None, '') else 'NOT AVAILABLE'}")
        elif isinstance(payload, list):
            for item in payload:
                if isinstance(item, dict):
                    status = item.get("status", "")
                    label = item.get("name") or item.get("title") or ""
                    value = item.get("value") or item.get("evidence") or item.get("detail") or ""
                    lines.append(f"- [{status}] {label}: {value}")
                else:
                    lines.append(f"- {item}")
        else:
            lines.append(str(payload))
        lines.append("")
    if operator_note:
        lines += ["## Operator note", "", operator_note, ""]
    lines += [
        "## Limitations",
        "",
        "- Fields marked NOT AVAILABLE or NOT TESTED were not observed on this device.",
        "- No result in this report was obtained by bypassing authentication.",
        "",
    ]
    return "\n".join(lines)


__all__ = [
    "DiagnosticField",
    "RecoveryStep",
    "collect",
    "parse_optical",
    "parse_wan",
    "parse_pppoe",
    "parse_uptime",
    "parse_interfaces",
    "render_report",
    "run_recovery",
    "AVAILABLE",
    "UNAVAILABLE",
    "NOT_TESTED",
    "PASSED",
    "FAILED",
    "PENDING",
]
