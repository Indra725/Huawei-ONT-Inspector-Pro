"""Device identification for Huawei ONT families.

The detector is deliberately evidence-driven: a field is only reported when a
device actually emitted it. Anything not observed stays None and is surfaced in
the GUI as "NOT AVAILABLE" rather than being guessed. Firmware variants differ
widely, so no command is assumed to exist on any family.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable

from .security import sanitize_console_text

# Read-only command candidates, ordered from richest to most conservative.
# Every entry is optional: unsupported commands simply yield nothing.
CLI_COMMANDS: tuple[str, ...] = (
    "display version",
    "display deviceinfo",
    "display sysinfo",
    "display equipment",
    "display wan-info",
    "display lan-info",
    "display uptime",
)

SHELL_COMMANDS: tuple[str, ...] = (
    "cat /proc/uptime",
    "cat /etc/version",
    "cat /etc/hw_version",
    "ifconfig",
    "cat /proc/net/dev",
)

FAMILY_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bHG8145[A-Za-z0-9]*\b", re.I), "HG8145"),
    (re.compile(r"\bHG8245[A-Za-z0-9]*\b", re.I), "HG8245"),
    (re.compile(r"\bEG8145[A-Za-z0-9]*\b", re.I), "EG8145"),
    (re.compile(r"\bHG8546[A-Za-z0-9]*\b", re.I), "HG8546"),
    (re.compile(r"\bHN[0-9]{3,4}[A-Za-z0-9]*\b", re.I), "HN-series"),
    (re.compile(r"\bHG[0-9]{4}[A-Za-z0-9]*\b", re.I), "HG-series"),
    (re.compile(r"\bEG[0-9]{4}[A-Za-z0-9]*\b", re.I), "EG-series"),
)

_FIELD_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "manufacturer": (
        re.compile(r"(?im)^\s*(?:Manufacturer|Vendor|VENDOR)\s*[:=]\s*(\S.*)$"),
        re.compile(r"(?i)\bHuawei\b"),
    ),
    "model": (
        re.compile(r"(?im)^\s*(?:ProductModel|DeviceModel|ModelName|Model|Device\s+type)\s*[:=]?\s*[:=]?\s*(\S.*)$"),
        re.compile(r"(?im)^\s*ONT\s+type\s*:\s*(\S.*)$"),
    ),
    "hardware_version": (
        re.compile(r"(?im)^\s*(?:HardwareVersion|HWVer|Hardware\s*Version)\s*[:=]?\s*[:=]?\s*(\S.*)$"),
    ),
    "firmware_version": (
        re.compile(r"(?im)^\s*(?:SoftwareVersion|FirmwareVersion|MainVersion|Version)\s*[:=]?\s*[:=]?\s*(\S.*)$"),
    ),
    "software_build": (
        re.compile(r"(?im)^\s*(?:SoftwareBuild|BuildTime|Build\s+time|Compile\s*time)\s*[:=]?\s*[:=]?\s*(\S.*)$"),
    ),
    "serial_number": (
        re.compile(r"(?im)^\s*(?:SerialNumber|SN|Serial\s*No)\s*[:=]?\s*[:=]?\s*(\S.*)$"),
    ),
}

_UPTIME_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?im)^\s*(?:Uptime|Up\s*Time|System\s+uptime)\s*[:=]?\s*(.+)$"),
    re.compile(r"(?i)uptime\s+is\s+([^\r\n]+)"),
)

_IFACE_RE = re.compile(r"(?im)^\s*((?:LAN|WAN|ETH|veip|ppp|GE|XPON|SSID)[A-Za-z0-9_.\-/]*)\s+\S")

SERVICE_HINTS: dict[str, tuple[re.Pattern[str], ...]] = {
    "Telnet": (re.compile(r"(?i)\btelnet\b"),),
    "HTTP": (re.compile(r"(?i)\bhttp\b(?!s)"),),
    "HTTPS": (re.compile(r"(?i)\bhttps\b"),),
    "SSH": (re.compile(r"(?i)\bssh\b"),),
    "FTP": (re.compile(r"(?i)\bftp\b"),),
    "TR-069/CWMP": (re.compile(r"(?i)\b(tr-?069|cwmp)\b"),),
    "SNMP": (re.compile(r"(?i)\bsnmp\b"),),
}


@dataclass
class DeviceIdentity:
    """Fields observed on the device. Unknown fields stay None by design."""

    manufacturer: str | None = None
    model: str | None = None
    family: str | None = None
    hardware_version: str | None = None
    firmware_version: str | None = None
    software_build: str | None = None
    serial_number: str | None = None
    uptime: str | None = None
    lan_interfaces: list[str] = field(default_factory=list)
    wan_interfaces: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    command_count: int = 0

    def known_fields(self) -> int:
        keys = (
            self.manufacturer,
            self.model,
            self.hardware_version,
            self.firmware_version,
            self.software_build,
            self.uptime,
        )
        return sum(1 for key in keys if key)

    def to_dict(self) -> dict[str, object]:
        return {
            "manufacturer": self.manufacturer,
            "model": self.model,
            "family": self.family,
            "hardware_version": self.hardware_version,
            "firmware_version": self.firmware_version,
            "software_build": self.software_build,
            "serial_number": self.serial_number,
            "uptime": self.uptime,
            "lan_interfaces": list(self.lan_interfaces),
            "wan_interfaces": list(self.wan_interfaces),
            "services": list(self.services),
            "evidence": list(self.evidence),
            "command_count": self.command_count,
        }


def _first_match(patterns: Iterable[re.Pattern[str]], text: str) -> str | None:
    for pattern in patterns:
        match = pattern.search(text)
        if match:
            value = match.group(match.lastindex or 0).strip()
            if value:
                return sanitize_console_text(value, 160)
    return None


def detect_family(text: str) -> str | None:
    """Map free text to a Huawei ONT family label, or None when unknown."""
    for pattern, family in FAMILY_PATTERNS:
        if pattern.search(text):
            return family
    return None


def _collect_interfaces(text: str) -> tuple[list[str], list[str]]:
    lan: list[str] = []
    wan: list[str] = []
    for match in _IFACE_RE.finditer(text):
        name = match.group(1).strip()
        if not name or len(name) > 40:
            continue
        upper = name.upper()
        target = wan if upper.startswith("WAN") or upper.startswith("PPP") or "VEIP" in upper else lan
        if upper.startswith("SSID") or upper.startswith("XPON"):
            continue
        if name not in target:
            target.append(name)
    return lan[:24], wan[:24]


def identify_command_results(results: Iterable[object]) -> DeviceIdentity:
    """Build an identity from CommandResult-like objects (duck typed).

    Any object with .command and .output attributes is accepted, which keeps
    this module free of a hard dependency on the transport layer.
    """
    identity = DeviceIdentity()
    combined: list[str] = []
    per_command: dict[str, str] = {}

    for result in results:
        command = getattr(result, "command", "")
        output = sanitize_console_text(getattr(result, "output", ""), 200_000)
        if not output:
            continue
        identity.command_count += 1
        combined.append(f"# {command}\n{output}")
        per_command[command] = output

    text = "\n".join(combined)
    if not text:
        return identity

    identity.manufacturer = _first_match(_FIELD_PATTERNS["manufacturer"], text)
    identity.model = _first_match(_FIELD_PATTERNS["model"], text)
    identity.hardware_version = _first_match(_FIELD_PATTERNS["hardware_version"], text)
    identity.firmware_version = _first_match(_FIELD_PATTERNS["firmware_version"], text)
    identity.software_build = _first_match(_FIELD_PATTERNS["software_build"], text)
    identity.serial_number = _first_match(_FIELD_PATTERNS["serial_number"], text)
    identity.uptime = _first_match(_UPTIME_PATTERNS, text)

    identity.family = detect_family(text)
    identity.lan_interfaces, identity.wan_interfaces = _collect_interfaces(text)

    for service, patterns in SERVICE_HINTS.items():
        if any(pattern.search(text) for pattern in patterns):
            identity.services.append(service)

    for command in per_command:
        identity.evidence.append(command)
    return identity


def read_only_commands(privilege: str) -> tuple[str, ...]:
    """Return the read-only probe set appropriate for a reported privilege."""
    return SHELL_COMMANDS if privilege == "privileged-shell" else CLI_COMMANDS


__all__ = [
    "DeviceIdentity",
    "identify_command_results",
    "detect_family",
    "read_only_commands",
    "CLI_COMMANDS",
    "SHELL_COMMANDS",
]
