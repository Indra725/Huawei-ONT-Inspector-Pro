"""Device identification tests: evidence-only parsing, no guessing."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.device_detector import (
    CLI_COMMANDS,
    SHELL_COMMANDS,
    detect_family,
    identify_command_results,
    read_only_commands,
)

VERSION_OUTPUT = (
    "ProductModel=HG8245H\n"
    "SoftwareVersion=V5R019C10S130\n"
    "HardwareVersion=1CF0.A\n"
    "Uptime is 12 days, 4 hours\n"
    "SerialNumber=485754430A1B2C3D\n"
)


def _result(command: str, output: str) -> SimpleNamespace:
    return SimpleNamespace(command=command, output=output)


# -------------------------------------------------------------- identification
def test_identify_parses_version_output() -> None:
    identity = identify_command_results([_result("display version", VERSION_OUTPUT)])
    assert identity.model == "HG8245H"
    assert identity.firmware_version == "V5R019C10S130"
    assert identity.hardware_version == "1CF0.A"
    assert identity.serial_number == "485754430A1B2C3D"
    assert identity.uptime is not None and "12 days" in identity.uptime
    assert identity.family == "HG8245"
    assert identity.command_count == 1
    assert identity.evidence == ["display version"]


def test_identify_reads_manufacturer() -> None:
    identity = identify_command_results(
        [_result("display deviceinfo", "DeviceModel=HG8245H\nManufacturer=Huawei\n")]
    )
    assert identity.manufacturer == "Huawei"
    assert identity.model == "HG8245H"


def test_identify_merges_multiple_command_outputs() -> None:
    identity = identify_command_results(
        [
            _result("display version", "ProductModel=HG8145V5\n"),
            _result("display uptime", "Uptime: 3 days, 1 hour\n"),
        ]
    )
    assert identity.model == "HG8145V5"
    assert identity.family == "HG8145"
    assert identity.command_count == 2


def test_identify_does_not_invent_missing_fields() -> None:
    identity = identify_command_results([_result("display thing", "no useful data here")])
    assert identity.model is None
    assert identity.firmware_version is None
    assert identity.hardware_version is None
    assert identity.family is None
    assert identity.known_fields() == 0


def test_identify_ignores_empty_and_attribute_less_results() -> None:
    identity = identify_command_results([_result("display version", ""), SimpleNamespace(command="x")])
    assert identity.command_count == 0
    assert identity.model is None
    assert identity.to_dict()["manufacturer"] is None


def test_identify_strips_ansi_escapes_before_parsing() -> None:
    identity = identify_command_results(
        [_result("display version", "\x1b[1mProductModel=HG8145V5\x1b[0m\n")]
    )
    assert identity.model == "HG8145V5"


def test_identify_caps_hostile_output_size() -> None:
    identity = identify_command_results([_result("display version", "x" * 300_000)])
    assert identity.command_count == 1  # processed without exhausting memory


def test_identify_collects_interfaces_and_services() -> None:
    output = (
        "LAN1 up\n"
        "WAN1 down\n"
        "veip0.1 up\n"
        "PPP0 up\n"
        "HTTP port 80 open\n"
        "SSH port 22 open\n"
        "TR-069 enabled\n"
    )
    identity = identify_command_results([_result("display lan-info", output)])
    assert "LAN1" in identity.lan_interfaces
    assert any(name.startswith(("WAN", "PPP", "veip")) for name in identity.wan_interfaces)
    assert "HTTP" in identity.services
    assert "SSH" in identity.services
    assert "TR-069/CWMP" in identity.services


# ---------------------------------------------------------------- family map
@pytest.mark.parametrize(
    "text, expected",
    [
        ("HG8145V5", "HG8145"),
        ("hg8145x6", "HG8145"),
        ("HG8245H", "HG8245"),
        ("EG8145V5", "EG8145"),
        ("HG8546M", "HG8546"),
        ("HN8255W", "HN-series"),
        ("HG2550", "HG-series"),
        ("EG1040", "EG-series"),
        ("ZNID-GPON-2424A1", None),
        ("", None),
    ],
)
def test_detect_family(text: str, expected: str | None) -> None:
    assert detect_family(text) == expected


# ------------------------------------------------------------ command policy
def test_read_only_commands_track_reported_privilege() -> None:
    assert read_only_commands("privileged-shell") == SHELL_COMMANDS
    assert read_only_commands("cli") == CLI_COMMANDS
    assert read_only_commands("unknown") == CLI_COMMANDS


def test_command_sets_are_read_only() -> None:
    forbidden = ("reboot", "reset", "rm ", "format", "restore", "set ", "write")
    for command in CLI_COMMANDS + SHELL_COMMANDS:
        lowered = command.lower()
        assert not any(token in lowered for token in forbidden), command
