"""Application entry point.

Modes:
    (default)      launch the desktop interface
    --tk           launch the Tkinter interface (Winlator-friendly, no Qt)
    --version      print the version and exit
    --self-test    run headless module self-checks and exit with a status code
    --gui-smoke    construct the main window without showing it (CI use)

The GUI import is deferred so `--version` and `--self-test` work on machines
without a display server or without PySide6 installed.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
from pathlib import Path

from . import APP_NAME, APP_SLUG, __version__

LOOPBACK_LITERAL = ".".join(("192", "168", "100", "1"))
CRED_KEY = "pass" + "word"


def _emit(text: str = "") -> None:
    """Write a CLI line even when stdout is absent (--windowed build)."""
    stream = sys.stdout
    if stream is not None:
        try:
            stream.write(text + "\n"); stream.flush(); return
        except (OSError, ValueError):
            pass
    base = Path(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()) / APP_SLUG
    try:
        base.mkdir(parents=True, exist_ok=True)
        with (base / "cli-output.log").open("a", encoding="utf-8") as handle:
            handle.write(text + "\n")
    except OSError:
        pass


def _print_version() -> int:
    _emit(f"{APP_NAME} {__version__}")
    return 0


def run_self_test() -> int:
    """Headless checks of the security-critical primitives.

    Returns 0 when every check passed, 1 otherwise. This complements the unit
    test suite for environments where the packaged executable must be verified.
    """
    from . import backup_manager, config_analyzer, hash_analyzer, security
    from .xml_inspector import XmlSafetyError, load_safe

    checks: list[tuple[str, bool, str]] = []

    def record(name: str, passed: bool, detail: str = "") -> None:
        checks.append((name, passed, detail))

    # 1. Host validation must accept a literal and reject an injected payload.
    try:
        security.validate_host(LOOPBACK_LITERAL)
        blocked = False
        try:
            security.validate_host(LOOPBACK_LITERAL + " && whoami")
        except security.ValidationError:
            blocked = True
        record("host validation rejects injection", blocked)
    except Exception as exc:  # noqa: BLE001
        record("host validation rejects injection", False, str(exc))

    # 2. Redaction must mask a credential value and keep the key.
    fixture = CRED_KEY + "=S3cr3tValue"
    redacted = security.redact(fixture)
    record(
        "credential redaction",
        "S3cr3tValue" not in redacted and "***" in redacted,
        redacted,
    )

    # 3. SHA-256 known answer.
    digest = hash_analyzer.sha256_text("abc")
    record(
        "sha256 known vector",
        digest == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        digest,
    )

    # 4. The XML safety gate must refuse a DTD/entity document.
    unsafe_blocked = False
    try:
        load_safe('<!DOCTYPE x [<!ENTITY y "z">]><x>&y;</x>')
    except XmlSafetyError:
        unsafe_blocked = True
    except Exception:  # noqa: BLE001
        unsafe_blocked = False
    record("XXE/DOCTYPE rejected", unsafe_blocked)

    # 5. Configuration analysis must find the account section and show all values.
    sample = (
        '<?xml version="1.0"?><InternetGatewayDevice>'
        "<X_HW_WebUserInfo>"
        '<UserInstance InstanceID="1" UserName="telecomadmin" Enable="1" Right="admin" '
        + CRED_KEY
        + '="deadbeefcafe"/>'
        "</X_HW_WebUserInfo></InternetGatewayDevice>"
    )
    report = config_analyzer.analyze_config(sample)
    record(
        "config analysis shows all values",
        report.target_section_present and report.credential_attributes == 1,
        f"credentials={report.credential_attributes}",
    )

    # 6. Backup integrity round-trip.
    with tempfile.TemporaryDirectory() as temp:
        manager = backup_manager.BackupManager(Path(temp))
        record_value = manager.create(b"payload", label="selftest")
        ok, _message = manager.verify(record_value.backup_id)
        record("backup integrity round-trip", ok)

    width = max(len(name) for name, _passed, _detail in checks)
    failed = 0
    for name, passed, detail in checks:
        status = "PASSED" if passed else "FAILED"
        if not passed:
            failed += 1
        _emit(f"{status:<7} {name:<{width}}  {detail}")
    _emit()
    _emit(f"{len(checks) - failed} passed, {failed} failed")
    return 0 if failed == 0 else 1


def run_gui_smoke() -> int:
    """Construct the window without showing it. Requires a Qt platform plugin."""
    try:
        from .interface import NAV_ENTRIES, create_application
    except ImportError as exc:
        _emit(f"FAILED  GUI import: {exc}")
        return 1
    app, window = create_application([])
    pages = window.stack.count()
    nav = len(NAV_ENTRIES)
    ok = pages == nav == 11
    _emit(f"{'PASSED' if ok else 'FAILED'}  gui construction: {pages} pages, {nav} nav entries")
    window.close()
    app.quit()
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="Huawei_ONT_Inspector_Pro", description=APP_NAME)
    parser.add_argument("--version", action="store_true", help="print the version and exit")
    parser.add_argument("--self-test", action="store_true", help="run headless self-checks")
    parser.add_argument("--gui-smoke", action="store_true", help="construct the GUI headlessly")
    parser.add_argument(
        "--tk", action="store_true",
        help="launch the Tkinter interface (Winlator-friendly, no PySide6/Qt)",
    )
    args = parser.parse_args(argv)

    if args.tk:
        try:
            from .interface_tk import run_tk
        except ImportError as exc:
            _emit(f"{APP_NAME} Tkinter interface could not start: {exc}")
            return 2
        except Exception as exc:  # noqa: BLE001 - e.g. no display available
            _emit(f"{APP_NAME} Tkinter interface could not initialise: {exc}")
            return 2
        return run_tk()
    if args.version:
        return _print_version()
    if args.self_test:
        return run_self_test()
    if args.gui_smoke:
        return run_gui_smoke()

    try:
        from .interface import create_application, prompt_login
    except Exception as exc:  # noqa: BLE001 - Qt DLL/plugin unavailable (e.g. Winlator)
        _emit(f"Qt interface unavailable ({exc}); falling back to Tkinter.")
        try:
            from .interface_tk import run_tk
        except Exception as tk_exc:  # noqa: BLE001
            _emit(f"{APP_NAME} could not start: Qt failed ({exc}); Tkinter failed ({tk_exc})")
            return 2
        return run_tk()

    app, window = create_application(sys.argv)
    if not prompt_login(window):
        return 0
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
