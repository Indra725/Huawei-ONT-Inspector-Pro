"""Diagnostics and access-recovery tests, including status honesty."""

from __future__ import annotations

import pytest

from app.diagnostics import (
    AVAILABLE,
    FAILED,
    NOT_TESTED,
    PASSED,
    UNAVAILABLE,
    collect,
    parse_interfaces,
    parse_optical,
    parse_pppoe,
    parse_uptime,
    parse_wan,
    render_report,
    run_recovery,
)
from tests.fake_telnet_server import closed_port


def _by_name(fields, name: str):
    return next(field for field in fields if field.name == name)


# ------------------------------------------------------------------- optical
def test_parse_optical_reads_both_powers() -> None:
    fields = parse_optical("Rx optical power: -18.42 dBm\nTx optical power: 2.15 dBm")
    rx = _by_name(fields, "RX optical power")
    tx = _by_name(fields, "TX optical power")
    assert rx.value == "-18.42 dBm" and rx.status == AVAILABLE
    assert tx.value == "2.15 dBm" and tx.status == AVAILABLE


def test_parse_optical_reports_absence_honestly() -> None:
    fields = parse_optical("no optical data here")
    assert all(field.status == UNAVAILABLE for field in fields)
    assert all(field.value == "" for field in fields)


# ----------------------------------------------------------------------- wan
def test_parse_wan_reads_address_and_mode() -> None:
    fields = parse_wan("WAN IP: 203.0.113.9\nMode: PPPoE")
    assert _by_name(fields, "WAN IP address").value == "203.0.113.9"
    assert _by_name(fields, "WAN mode").value == "PPPOE"


def test_parse_wan_absence() -> None:
    assert all(field.status == UNAVAILABLE for field in parse_wan("nothing here"))


def test_parse_pppoe_reads_state() -> None:
    fields = parse_pppoe("PPPoE state: up")
    assert _by_name(fields, "PPPoE state").value == "up"
    assert _by_name(fields, "PPPoE state").status == AVAILABLE


def test_parse_uptime_reads_value() -> None:
    assert _by_name(parse_uptime("Uptime: 12 days, 4 hours"), "Uptime").value == "12 days, 4 hours"


def test_parse_interfaces_marks_link_state() -> None:
    fields = parse_interfaces("LAN1 up link\nWAN1 down\nnot an interface line")
    names = [field.name for field in fields]
    assert "Interface LAN1" in names
    assert "Interface WAN1" in names
    assert all(field.status == AVAILABLE for field in fields)


def test_parse_interfaces_caps_result_size() -> None:
    text = "\n".join(f"LAN{index} up" for index in range(100))
    assert len(parse_interfaces(text)) == 32


# ------------------------------------------------------------------- collect
def test_collect_without_output_is_not_tested() -> None:
    fields = collect({})
    assert len(fields) == 1
    assert fields[0].status == NOT_TESTED


def test_collect_merges_outputs() -> None:
    fields = collect(
        {
            "display version": "Uptime: 3 days",
            "display optical-module-info": "Rx optical power: -20.1 dBm",
        }
    )
    assert _by_name(fields, "Uptime").value == "3 days"
    assert _by_name(fields, "RX optical power").status == AVAILABLE


# ------------------------------------------------------------- recovery flow
def test_recovery_rejects_invalid_target() -> None:
    steps = run_recovery("bad host;id")
    assert len(steps) == 1
    assert steps[0].status == FAILED
    assert steps[0].to_dict()["number"] == 1


def test_recovery_runs_read_only_checks(loopback: str) -> None:
    steps = run_recovery(
        loopback,
        web_port=closed_port(),
        telnet_port=closed_port(),
        timeout=1.0,
    )
    numbered = {step.number: step for step in steps}
    assert numbered[1].status == PASSED
    assert numbered[2].status == NOT_TESTED  # physical link is a human check
    assert numbered[3].status == FAILED  # nothing listening on the web port
    assert numbered[4].status == FAILED
    assert numbered[5].status == NOT_TESTED  # no credential probe supplied
    assert numbered[8].status == NOT_TESTED
    assert "bypass" in numbered[8].detail


def test_recovery_uses_authorized_credential_probe(loopback: str) -> None:
    steps = run_recovery(
        loopback,
        web_port=closed_port(),
        telnet_port=closed_port(),
        timeout=1.0,
        credential_probe=lambda: (True, "login accepted"),
    )
    assert next(step for step in steps if step.number == 5).status == PASSED


def test_recovery_contains_probe_errors(loopback: str) -> None:
    def boom() -> tuple[bool, str]:
        raise RuntimeError("probe exploded")

    steps = run_recovery(
        loopback, web_port=closed_port(), telnet_port=closed_port(), timeout=1.0, credential_probe=boom
    )
    step = next(item for item in steps if item.number == 5)
    assert step.status == FAILED
    assert "probe exploded" in step.evidence


def test_recovery_marks_unreachable_ports_with_reason(loopback: str) -> None:
    steps = run_recovery(loopback, web_port=80, telnet_port=closed_port(), timeout=1.0)
    telnet_step = next(step for step in steps if step.number == 4)
    assert telnet_step.evidence  # a reason is always attached


# -------------------------------------------------------------------- report
def test_render_report_marks_status_and_limitations() -> None:
    report = render_report(
        "ONT Diagnostics",
        {
            "Device": {"Model": "HG8245H", "Firmware": ""},
            "Fields": [
                {"name": "RX optical power", "value": "-18.4 dBm", "status": AVAILABLE},
                {"name": "TX optical power", "value": "", "status": NOT_TESTED},
            ],
        },
        operator_note="captured during maintenance window",
    )
    assert report.startswith("# ONT Diagnostics")
    assert "- Model: HG8245H" in report
    assert "- Firmware: NOT AVAILABLE" in report
    assert "[AVAILABLE] RX optical power: -18.4 dBm" in report
    assert "[NOT TESTED] TX optical power" in report
    assert "## Operator note" in report
    assert "## Limitations" in report
    assert "bypassing authentication" in report
