import gzip
import io
import tarfile

from app.config_reader import aes_ecb_crypt, credential_summary
from app.fiberhome_webadmin_forensics import (
    HASH_MSG, NOT_FOUND_MSG, analyze_backup, analyze_text)

KEY = b"ABCDEFGHIJKLMNOP"


def _uci(user="UCI_NULL", password="UCI_NULL", section="X_FH_UserInfo"):
    return (f"config interface 'InternetGatewayDevice__{section}__'\n"
            f"\toption UserId '{user}'\n"
            f"\toption Password '{password}'\n")


def _backup(files: dict[str, str], xor_start=0x4A) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    packed = gzip.compress(buffer.getvalue(), mtime=0)
    return bytes(b ^ ((xor_start + i) & 0xFF) for i, b in enumerate(packed))


def _enc(plain: str) -> str:
    raw = plain.encode()
    raw += b"\x00" * (16 - len(raw) % 16)
    return aes_ecb_crypt(raw, KEY, decrypt=False).hex().upper()


def test_uci_null_is_placeholder_not_password():
    report = analyze_backup(_backup({"usrconfig_conf": _uci()}),
                            source_name="msf:312067")
    assert report.status == "UCI_NULL"
    assert NOT_FOUND_MSG in report.message
    assert report.findings[0].username_status == "UCI_NULL"
    assert report.findings[0].password_value == ""
    assert "usrconfig_conf" in report.files_analyzed[0]
    assert "UCI_NULL" in report.render()


def test_empty_fields_not_found():
    report = analyze_text(_uci("", ""))
    assert report.status == "NOT FOUND"
    assert report.message == NOT_FOUND_MSG


def test_encrypted_password_decrypted():
    report = analyze_text(_uci(_enc("admin"), _enc("rahasia123")))
    assert report.status == "DECRYPTED"
    assert report.findings[0].username == "admin"
    assert report.findings[0].password_value == "rahasia123"


def test_plaintext_password_found():
    report = analyze_text(_uci("admin", "polos123"))
    assert report.status == "FOUND"
    assert report.findings[0].password_value == "polos123"
    assert report.findings[0].stored_format == "plaintext"


def test_hash_detected_not_recoverable():
    report = analyze_text(_uci("admin", "a" * 64))
    assert report.status == "HASH DETECTED"
    assert report.message == HASH_MSG
    assert report.findings[0].password_value == ""


def test_alternative_auth_section_related_not_webadmin():
    text = _uci() + (
        "config interface 'InternetGatewayDevice__DeviceInfo__"
        "X_FH_Account__X_FH_CLITelnetAccess__'\n"
        "\toption Username 'root'\n\toption Password 'cli123'\n")
    report = analyze_text(text)
    assert report.status == "UCI_NULL"
    assert any("CLITelnetAccess" in s for s in report.related_sections)


def test_multi_file_archive_all_analyzed():
    report = analyze_backup(_backup({
        "usrconfig_conf": _uci(),
        "voice_digitmap_conf": "config key 'dig_map'\n",
        "webui_conf": _uci("admin", "dariwebui", section="WebUser"),
    }))
    assert len(report.files_analyzed) == 3
    assert report.status == "FOUND"
    assert any(f.source_file == "webui_conf" for f in report.findings)


def test_damaged_file_not_found_no_crash():
    for payload in (b"", b"\x00\x01\x02rusak", b"PK\x03\x04bukan"):
        report = analyze_backup(payload)
        assert report.status == "NOT FOUND"
        assert report.message == NOT_FOUND_MSG


def test_reader_summary_web_admin_forensics():
    summary = credential_summary(_uci())
    assert "Web Admin Info" in summary
    assert "Web Admin Credential Analysis" in summary
    assert NOT_FOUND_MSG in summary
