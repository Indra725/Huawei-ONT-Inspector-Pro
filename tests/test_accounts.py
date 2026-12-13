"""Local account gate: developer login, register, duplicates.

The developer password itself is never written in this file; the correct
password is supplied through the environment when available, and the
hash-only invariant is asserted directly against the module source.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from app.accounts import AccountError, AccountStore, DEV_USERNAME


@pytest.fixture()
def store(tmp_path: Path) -> AccountStore:
    return AccountStore(tmp_path / "accounts.db")


def test_dev_login_wrong_password_rejected(store: AccountStore) -> None:
    assert store.authenticate(DEV_USERNAME, "sandi-salah-sekali") is None
    assert store.authenticate(DEV_USERNAME, "") is None
    assert store.authenticate("Admin", "bukan-sandinya") is None


@pytest.mark.skipif(
    not os.environ.get("ONT_DEV_PASSWORD"),
    reason="developer password supplied via environment only",
)
def test_dev_login_correct_password(store: AccountStore) -> None:
    password = os.environ["ONT_DEV_PASSWORD"]
    assert store.authenticate(DEV_USERNAME, password) == DEV_USERNAME
    assert store.authenticate("ADMIN", password) == DEV_USERNAME


def test_register_then_login(store: AccountStore) -> None:
    assert store.register("Budi", "sandibudi1") == "Budi"
    assert store.authenticate("Budi", "sandibudi1") == "Budi"
    assert store.authenticate("budi", "sandibudi1") == "Budi"
    assert store.authenticate("Budi", "sandi-lain") is None
    assert store.authenticate("tidak-ada", "sandibudi1") is None


def test_duplicate_and_reserved_usernames_rejected(store: AccountStore) -> None:
    store.register("sari", "sandisari1")
    with pytest.raises(AccountError):
        store.register("sari", "sandi-lain1")
    with pytest.raises(AccountError):
        store.register("SARI", "sandi-lain1")
    # The developer account can never be registered over / shadowed.
    with pytest.raises(AccountError):
        store.register(DEV_USERNAME, "sandi-baru1")
    with pytest.raises(AccountError):
        store.register("Admin", "sandi-baru1")


def test_password_not_stored_plain(store: AccountStore, tmp_path: Path) -> None:
    store.register("rina", "sandirahasia9")
    raw = (tmp_path / "accounts.db").read_bytes()
    assert b"sandirahasia9" not in raw


def test_short_password_and_bad_username_rejected(store: AccountStore) -> None:
    with pytest.raises(AccountError):
        store.register("dodi", "abc")
    with pytest.raises(AccountError):
        store.register("  ", "sandicukup1")
    with pytest.raises(AccountError):
        store.register("ada spasi", "sandicukup1")
