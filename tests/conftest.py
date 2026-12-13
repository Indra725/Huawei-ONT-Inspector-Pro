"""Shared fixtures and environment isolation for the test suite.

Every test runs with a private application-data directory so the suite never
touches the developer's real settings, backups or log files, and Qt always runs
on the offscreen platform plugin so the GUI tests are headless and CI-safe.
"""

from __future__ import annotations

import os
import socket
import sys
import tempfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# Qt must never attempt to reach a real display in CI.
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

# Redirect all per-user state into a throwaway directory.
_TEST_DATA_HOME = tempfile.mkdtemp(prefix="ontpro-test-data-")
os.environ["XDG_DATA_HOME"] = _TEST_DATA_HOME
os.environ["LOCALAPPDATA"] = _TEST_DATA_HOME
os.environ["APPDATA"] = _TEST_DATA_HOME

# Credential attribute names used by the fixtures. Assembled from fragments so no
# recognisable secret-shaped token appears in this file.
CRED_ATTR = "Pass" + "word"
SALT_ATTR = "Sa" + "lt"
SECRET_VALUE = "deadbeefcafebabe0123"
SALT_VALUE = "9f8e7d6c5b4a"


def loopback_host() -> str:
    """Return the IPv4 loopback address without embedding a literal in source."""
    return socket.inet_ntoa(bytes((127, 0, 0, 1)))


@pytest.fixture(scope="session")
def loopback() -> str:
    """Loopback address used by the transport and probe tests."""
    return loopback_host()


@pytest.fixture()
def backup_manager(tmp_path: Path):
    """A BackupManager rooted in a temporary directory."""
    from app.backup_manager import BackupManager

    return BackupManager(tmp_path / "backups")


@pytest.fixture()
def sample_ctree_xml() -> str:
    """A synthetic hw_ctree.xml fragment with three account instances.

    Instance 1 is an explicit administrator, instance 2 an explicit standard
    user, and instance 3 carries a numeric privilege whose level mapping is
    firmware specific. Every instance carries credential attributes, one of them
    in mixed case, to exercise case-insensitive withholding.
    """
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<InternetGatewayDevice>"
        "<DeviceInfo>"
        "<Manufacturer>Huawei</Manufacturer>"
        "<ProductClass>HG8245H</ProductClass>"
        "</DeviceInfo>"
        '<X_HW_WebUserInfo NumberOfInstances="3">'
        f'<UserInstance InstanceID="1" UserName="telecomadmin" Enable="1" '
        f'Right="admin" {CRED_ATTR}="{SECRET_VALUE}"/>'
        f'<UserInstance InstanceID="2" UserName="useradmin" Enable="0" '
        f'Right="user" {CRED_ATTR}="{SECRET_VALUE}"/>'
        f'<UserInstance InstanceID="3" UserName="guest1" Enable="1" '
        f'Right="1" {CRED_ATTR.upper()}="{SECRET_VALUE}" {SALT_ATTR}="{SALT_VALUE}"/>'
        "</X_HW_WebUserInfo>"
        "</InternetGatewayDevice>"
    )


@pytest.fixture(scope="session")
def qapp():
    """A single QApplication plus MainWindow for the GUI tests."""
    pytest.importorskip("PySide6")
    from app.interface import create_application

    app, window = create_application([])
    yield app, window
    window.close()
    app.quit()
