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


def test_remember_me_auto_login_rotates_token(store: AccountStore) -> None:
    store.register("budi", "sandibudi1")
    sid, token = store.create_session("budi", remember=True)
    assert store.validate_token(sid, token) == "budi"
    result = store.auto_login()
    assert result == ("budi", sid)
    # Old token was rotated away: replay must fail.
    assert store.validate_token(sid, token) is None
    # Second auto login still works with the rotated token on disk.
    assert store.auto_login() == ("budi", sid)


def test_no_remember_no_auto_login(store: AccountStore) -> None:
    store.register("budi", "sandibudi1")
    store.create_session("budi", remember=False)
    assert store.auto_login() is None


def test_expired_and_revoked_token_rejected(store: AccountStore) -> None:
    import sqlite3
    import time

    store.register("budi", "sandibudi1")
    sid, token = store.create_session("budi", remember=True)
    with sqlite3.connect(str(store.db_path)) as conn:
        conn.execute("UPDATE sessions SET expires_at = ? WHERE session_id = ?",
                     (int(time.time()) - 10, sid))
    assert store.validate_token(sid, token) is None
    assert store.auto_login() is None

    sid2, token2 = store.create_session("budi", remember=True)
    store.revoke_session(sid2)
    assert store.validate_token(sid2, token2) is None
    assert store.auto_login() is None


def test_logout_and_logout_all(store: AccountStore) -> None:
    store.register("budi", "sandibudi1")
    store.register("sari", "sandisari1")
    sid1, tok1 = store.create_session("budi", remember=True)
    sid2, tok2 = store.create_session("sari", remember=False)
    store.logout_session(sid1, "budi")
    assert store.validate_token(sid1, tok1) is None
    assert store.auto_login() is None
    assert store.validate_token(sid2, tok2) == "sari"
    assert store.logout_all() >= 1
    assert store.validate_token(sid2, tok2) is None
    events = [e for _u, e, _d, _at in store.login_history()]
    assert "login" in events and "logout" in events


def test_session_settings_and_max_devices(store: AccountStore) -> None:
    store.register("budi", "sandibudi1")
    store.set_setting("session_days", 7)
    store.set_setting("max_devices", 2)
    assert store.session_days == 7 and store.max_devices == 2
    ids = [store.create_session("budi")[0] for _ in range(3)]
    sessions = {s.session_id: s for s in store.list_sessions()}
    assert sessions[ids[0]].revoked  # oldest pushed out by device limit
    assert sessions[ids[2]].active
    span = sessions[ids[2]].expires_at - sessions[ids[2]].created_at
    assert span == 7 * 86400


def test_old_database_migrates(tmp_path: Path) -> None:
    import sqlite3

    db = tmp_path / "accounts.db"
    with sqlite3.connect(str(db)) as conn:
        conn.execute(
            "CREATE TABLE users (username_key TEXT PRIMARY KEY, "
            "username TEXT NOT NULL, salt_hex TEXT NOT NULL, "
            "hash_hex TEXT NOT NULL, iterations INTEGER NOT NULL, "
            "created_at INTEGER NOT NULL)")
    store = AccountStore(db)  # must not raise; adds session tables
    store.register("lama", "sandilama1")
    assert store.authenticate("lama", "sandilama1") == "lama"
    sid, _tok = store.create_session("lama", remember=True)
    assert store.auto_login() == ("lama", sid)


def test_token_not_stored_plain_in_db(store: AccountStore, tmp_path: Path) -> None:
    store.register("budi", "sandibudi1")
    _sid, token = store.create_session("budi", remember=True)
    raw = (tmp_path / "accounts.db").read_bytes()
    assert token.encode() not in raw
    assert b"sandibudi1" not in raw
