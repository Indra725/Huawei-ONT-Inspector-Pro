"""Entry-point tests: version, self-test and GUI smoke modes."""

from __future__ import annotations

from app import APP_NAME, __version__
from app.main import main, run_gui_smoke, run_self_test


def test_version_flag_prints_name_and_version(capsys) -> None:
    assert main(["--version"]) == 0
    out = capsys.readouterr().out
    assert APP_NAME in out
    assert __version__ in out


def test_headless_self_test_passes(capsys) -> None:
    assert run_self_test() == 0
    out = capsys.readouterr().out
    assert "0 failed" in out
    assert "FAILED" not in out


def test_gui_smoke_mode_constructs_window(qapp, capsys) -> None:
    assert run_gui_smoke() == 0
    out = capsys.readouterr().out
    assert "PASSED" in out
    assert "11 pages" in out
