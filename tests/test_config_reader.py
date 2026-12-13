"""Universal config reader tests with synthetic containers."""

from __future__ import annotations

import gzip
import hashlib
import hmac
import io
import struct
import tarfile
import zlib

from app.config_reader import (
    aes_cbc_crypt, analyze_pe, huawei_dollar2_decrypt, read_config)

XML = (
    b'<?xml version="1.0"?><InternetGatewayDevice>'
    b'<UserInfo UserName="telecomadmin" Password="$2secret" Salt="abc"/>'
    b'<WLAN SSID="affiya" PreSharedKey="wifi1234"/></InternetGatewayDevice>'
)


def test_plain_xml_all_values_shown():
    doc = read_config(XML, name="hw_ctree.xml")
    assert doc.format_label == "XML"
    assert "telecomadmin" in doc.text
    assert "$2secret" in doc.text
    assert "wifi1234" in doc.text
    assert "REDACTED" not in doc.text


def _huawei_container(xml: bytes) -> bytes:
    salt = bytes(range(16))
    key = salt + bytes(16)
    for _ in range(8192):
        key = hashlib.sha256(key + b"hex:13395537D2730554A176799F6D56A239").digest()
    compressed = gzip.compress(xml)
    trim = 16 - (salt[15] & 0x0F)
    padded = compressed + bytes(trim)
    pad_len = (-len(padded)) % 16
    padded += bytes(pad_len)
    # reader trims `trim` bytes after decrypt; account for block padding by
    # choosing xml whose gzip length makes total align via extra zeros in trim
    ciphertext = aes_cbc_crypt(padded, key, salt, decrypt=False)
    trailer = hmac.new(key, ciphertext, hashlib.sha256).digest()
    return b"\x01\x00\x00\x00" + b"\x00\x00\x00\x00" + salt + ciphertext + trailer


def test_huawei_encrypted_hw_ctree():
    # gzip output length varies; pad XML with a comment until alignment works:
    # reader removes exactly `trim` tail bytes, so compressed+trim must be a
    # multiple of 16 for a faithful synthetic container.
    salt_last = 15
    trim = 16 - (salt_last & 0x0F)
    xml = XML
    for i in range(64):
        if (len(gzip.compress(xml)) + trim) % 16 == 0:
            break
        xml = XML.replace(b"</InternetGatewayDevice>",
                          b"<!--" + b"x" * i + b"--></InternetGatewayDevice>")
    doc = read_config(_huawei_container(xml), name="TELECOMADMIN_1.bin", brand="huawei")
    assert doc.brand == "Huawei"
    assert "telecomadmin" in doc.text
    assert "wifi1234" in doc.text
    assert any("HMAC" in note and "cocok" in note for note in doc.notes)


def _fiberhome_container(start: int = 0x27) -> bytes:
    tar_buffer = io.BytesIO()
    with tarfile.open(fileobj=tar_buffer, mode="w") as archive:
        uci = (b"config interface 'wan'\n"
               b"\toption username 'Jaman'\n"
               b"\toption password 'pppoe-secret'\n")
        info = tarfile.TarInfo("usrconfig_conf")
        info.size = len(uci)
        archive.addfile(info, io.BytesIO(uci))
    compressed = gzip.compress(tar_buffer.getvalue())
    return bytes(b ^ ((start + i) & 0xFF) for i, b in enumerate(compressed))


def test_fiberhome_usrconfig_xor():
    for start in (0x27, 0x28):
        doc = read_config(_fiberhome_container(start),
                          name="usrconfig_conf.bin", brand="fiberhome")
        assert doc.brand == "FiberHome"
        assert "usrconfig_conf" in doc.text
        assert "pppoe-secret" in doc.text


def test_zte_nokia_cfg_header_zlib():
    payload = b"\x00\x12\x31\x23" + bytes(16) + zlib.compress(XML)
    doc = read_config(payload, name="config.cfg", brand="zte")
    assert "telecomadmin" in doc.text
    assert "zlib" in doc.format_label


def test_gzip_and_text_and_unknown_binary():
    doc = read_config(gzip.compress(XML), name="config.gz")
    assert "wifi1234" in doc.text
    doc = read_config(b"option ssid 'rumah'\n", name="wireless.cnfg")
    assert "rumah" in doc.text
    doc = read_config(bytes(range(256)) * 2, name="mystery.bin")
    assert "Hex dump" in doc.text
    assert doc.text.strip()


def _synthetic_pe() -> bytes:
    # Minimal PE32+ with one .text section, one import, PyInstaller marker.
    e_lfanew = 0x80
    opt_size = 240
    header_size = e_lfanew + 4 + 20 + opt_size + 40
    section_rva = 0x1000
    section_raw = 0x200
    data = bytearray(0x600)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, e_lfanew)
    data[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"
    coff = e_lfanew + 4
    struct.pack_into("<HHIIIHH", data, coff, 0x8664, 1, 1700000000, 0, 0,
                     opt_size, 0x2022)
    opt = coff + 20
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<I", data, opt + 16, 0x1000)          # entry RVA
    struct.pack_into("<Q", data, opt + 24, 0x140000000)     # image base
    struct.pack_into("<H", data, opt + 68, 3)               # console
    struct.pack_into("<I", data, opt + 108, 16)             # data dirs
    # import directory at RVA 0x1100 (file offset 0x300)
    struct.pack_into("<II", data, opt + 112 + 8, 0x1100, 40)
    sec = opt + opt_size
    data[sec:sec + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", data, sec + 8, 0x400, section_rva, 0x400, section_raw)
    # import descriptor at 0x300: OFT=0x1140, name=0x1180, FT=0x1140
    struct.pack_into("<IIIII", data, 0x300, 0x1140, 0, 0, 0x1180, 0x1140)
    # thunk at 0x340 -> hint/name RVA 0x1190
    struct.pack_into("<Q", data, 0x340, 0x1190)
    struct.pack_into("<Q", data, 0x348, 0)
    data[0x380:0x380 + 13] = b"KERNEL32.dll\x00"
    struct.pack_into("<H", data, 0x390, 0)
    data[0x392:0x392 + 12] = b"CreateFileA\x00"
    marker = b"PyInstaller bootloader"
    data[0x3C0:0x3C0 + len(marker)] = marker
    utf16 = "HaloDunia".encode("utf-16-le")
    data[0x400:0x400 + len(utf16)] = utf16
    assert header_size <= section_raw
    return bytes(data)


def test_pe_analysis():
    doc = analyze_pe(_synthetic_pe())
    assert doc is not None
    assert "x64" in doc.text
    assert ".text" in doc.text
    assert "entropy=" in doc.text
    assert "KERNEL32.dll" in doc.text
    assert "CreateFileA" in doc.text
    assert "PyInstaller" in doc.text
    assert "HaloDunia" in doc.text
    # also routed through read_config
    routed = read_config(_synthetic_pe(), name="tool.exe")
    assert routed.brand == "Windows PE"


def _b93_encode(data: bytes) -> str:
    out = []
    for i in range(0, len(data), 4):
        value = int.from_bytes(data[i:i + 4].ljust(4, b"\x00"), "little")
        for _ in range(5):
            digit = value % 93
            value //= 93
            out.append("~" if digit == 0x1E else chr(digit + 0x21))
    return "".join(out)


def _dollar2(plain: str, iv_seed: int = 16) -> str:
    from app.config_reader import _HUAWEI_DOLLAR2_KEY
    raw = plain.encode()
    raw += b"\x00" * ((16 - len(raw) % 16) % 16)
    iv = bytes((iv_seed + i) & 0xFF for i in range(16))
    ciphertext = aes_cbc_crypt(raw, _HUAWEI_DOLLAR2_KEY, iv, decrypt=False)
    return "$2" + _b93_encode(ciphertext + iv) + "$"


def test_huawei_pppoe_and_wifi_dollar2_decrypted_plain():
    xml = (
        '<InternetGatewayDevice>'
        '<WANPPPConnection Name="1_INTERNET_R_VID_0" Username="pelanggan01" '
        f'Password="{_dollar2("sandi-pppoe-123")}"/>'
        f'<WLAN SSID="rumah" PreSharedKey="{_dollar2("sandi-wifi-456")}"/>'
        '</InternetGatewayDevice>'
    ).encode()
    doc = read_config(xml, name="hw_ctree.xml", brand="huawei")
    assert "pelanggan01" in doc.text
    assert "sandi polos hasil dekripsi Huawei $2: sandi-pppoe-123" in doc.text
    assert "sandi polos hasil dekripsi Huawei $2: sandi-wifi-456" in doc.text
    assert "$2" in doc.text  # original value still shown beside the plain one


def test_huawei_web_account_hash_labelled_not_plain():
    digest = hashlib.sha256(
        hashlib.md5(b"contoh-sandi-web").hexdigest().encode()).hexdigest()
    xml = (
        '<InternetGatewayDevice><X_HW_WebUserInfoInstance '
        f'UserName="telecomadmin" Password="{_dollar2(digest)}" '
        'Salt="abc" PassMode="2"/></InternetGatewayDevice>'
    ).encode()
    doc = read_config(xml, name="hw_ctree.xml", brand="huawei")
    assert digest in doc.text
    assert "hash akun web" in doc.text
    assert "bukan sandi polos" in doc.text


def test_fiberhome_pppoe_aes_ecb_decrypted_plain():
    from app.config_reader import aes_ecb_crypt
    plain = b"sandi-fiber-789"
    padded = plain + b"\x00" * (32 - len(plain))
    hex_value = aes_ecb_crypt(
        padded, b"ABCDEFGHIJKLMNOP", decrypt=False).hex()
    uci = (
        "config interface 'wan'\n"
        "\toption username 'pelanggan02'\n"
        f"\toption password '{hex_value}'\n"
    ).encode()
    doc = read_config(uci, name="usrconfig_conf", brand="fiberhome")
    assert "pelanggan02" in doc.text
    assert hex_value in doc.text
    assert "sandi polos hasil dekripsi FiberHome AES-ECB: sandi-fiber-789" in doc.text


def _fiberhome_hex(plain: str) -> str:
    from app.config_reader import aes_ecb_crypt
    raw = plain.encode()
    raw += b"\x00" * ((16 - len(raw) % 16) % 16)
    return aes_ecb_crypt(raw, b"ABCDEFGHIJKLMNOP", decrypt=False).hex()


def test_fiberhome_username_hex_aes_ecb_decrypted_plain():
    # FiberHome encrypts usernames with the same hex AES-ECB scheme as
    # passwords: PPPoE Username (64 hex), SshUserName/TelnetUserName
    # and UserId (32 hex) must show original -> decrypted side by side.
    pppoe_user = _fiberhome_hex("pelanggan02@daffiya")
    assert len(pppoe_user) == 64
    ssh_user = _fiberhome_hex("sshuser01")
    telnet_user = _fiberhome_hex("telnetuser01")
    user_id = _fiberhome_hex("userid01")
    assert len(ssh_user) == len(telnet_user) == len(user_id) == 32
    uci = (
        "config interface 'wan'\n"
        f"\toption Username '{pppoe_user}'\n"
        f"\toption Password '{_fiberhome_hex('sandi-fiber-789')}'\n"
        "config interface 'service'\n"
        f"\toption SshUserName '{ssh_user}'\n"
        f"\toption TelnetUserName '{telnet_user}'\n"
        f"\toption UserId '{user_id}'\n"
        "\toption Username 'pelangganpolos'\n"
    ).encode()
    doc = read_config(uci, name="usrconfig_conf", brand="fiberhome")
    assert f"Username = {pppoe_user}  ->  " \
        "username polos hasil dekripsi FiberHome AES-ECB: " \
        "pelanggan02@daffiya" in doc.text
    assert f"SshUserName = {ssh_user}  ->  " \
        "username polos hasil dekripsi FiberHome AES-ECB: sshuser01" in doc.text
    assert f"TelnetUserName = {telnet_user}  ->  " \
        "username polos hasil dekripsi FiberHome AES-ECB: " \
        "telnetuser01" in doc.text
    assert f"UserId = {user_id}  ->  " \
        "username polos hasil dekripsi FiberHome AES-ECB: userid01" in doc.text
    # Plain usernames keep their existing display, without annotation.
    assert "Username = pelangganpolos\n" in doc.text


def _xml_escape(value: str) -> str:
    return (value.replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;")
            .replace("'", "&apos;"))


def test_huawei_dollar2_xml_entities_unescaped_before_decrypt():
    # Find encodings whose base-93 body really contains XML-special
    # characters, then store them escaped exactly as hw_ctree XML does.
    specials = set('<>&"\'')
    covered: set[str] = set()
    cases = []
    for seed in range(256):
        encoded = _dollar2("sandi-entitas-1", iv_seed=seed)
        found = specials & set(encoded)
        if found - covered:
            covered |= found
            cases.append(encoded)
        if covered == specials:
            break
    assert covered == specials  # fixture really exercises every entity
    for encoded in cases:
        escaped = _xml_escape(encoded)
        assert "&" in escaped
        assert huawei_dollar2_decrypt(escaped) == "sandi-entitas-1"
        xml = (
            '<InternetGatewayDevice><WANPPPConnection '
            f'Username="pelanggan01" Password="{escaped}"/>'
            '</InternetGatewayDevice>'
        ).encode()
        doc = read_config(xml, name="hw_ctree.xml", brand="huawei")
        assert "sandi polos hasil dekripsi Huawei $2: sandi-entitas-1" in doc.text
        assert "tidak berhasil didekripsi" not in doc.text


def test_huawei_dollar2_long_multiblock_and_double_dollar_terminator():
    # Long web/CLI account value: 64-char digest = 4 AES blocks + IV.
    digest = hashlib.sha256(
        hashlib.md5(b"contoh-sandi-panjang").hexdigest().encode()).hexdigest()
    encoded = _dollar2(digest)
    assert len(encoded) == 103
    assert huawei_dollar2_decrypt(encoded) == digest
    assert huawei_dollar2_decrypt(_xml_escape(encoded)) == digest

    # Even longer plain value spanning many blocks.
    long_plain = "sandi-sangat-panjang-" * 6
    assert huawei_dollar2_decrypt(_dollar2(long_plain)) == long_plain

    # Body itself ending in "$": stored value ends with "$$" and only
    # the final terminator may be stripped.
    for seed in range(4096):
        candidate = _dollar2("sandi-terminator", iv_seed=seed)
        if candidate.endswith("$$"):
            assert huawei_dollar2_decrypt(candidate) == "sandi-terminator"
            assert huawei_dollar2_decrypt(
                _xml_escape(candidate)) == "sandi-terminator"
            break
    else:  # pragma: no cover - deterministic fixture search
        raise AssertionError("no $$ fixture found")


def test_summary_categories_wan_pppoe_wifi_telnet_web():
    xml = (
        '<InternetGatewayDevice>'
        '<WANPPPConnection Name="1_INTERNET_R_VID_200" VLANID="200" '
        'ConnectionType="IP_Routed" Username="pelanggan01" '
        'Password="sandi-pppoe"/>'
        '<WLANConfigurationInstance SSID="rumah" PreSharedKey="sandi-wifi"/>'
        '<X_HW_CLIUserInfoInstance Username="root" Userpassword="sandi-cli"/>'
        '<X_HW_WebUserInfoInstance UserName="telecomadmin" '
        'Password="sandi-web"/>'
        '<ManagementServer ConnectionRequestPassword="sandi-tr069"/>'
        '</InternetGatewayDevice>'
    ).encode()
    doc = read_config(xml, name="hw_ctree.xml", brand="huawei")
    text = doc.text
    for header in ("--- WAN Info ---", "--- PPPoE Info ---",
                   "--- WiFi Info ---", "--- Telnet/SSH Info ---",
                   "--- Web Admin Info ---", "--- Lainnya ---"):
        assert header in text
    # Category order and membership.
    assert text.index("--- WAN Info ---") < text.index("VLANID = 200") \
        < text.index("--- PPPoE Info ---") \
        < text.index("Username = pelanggan01") \
        < text.index("--- WiFi Info ---") < text.index("SSID = rumah") \
        < text.index("--- Telnet/SSH Info ---") \
        < text.index("Userpassword = sandi-cli") \
        < text.index("--- Web Admin Info ---") \
        < text.index("UserName = telecomadmin") \
        < text.index("--- Lainnya ---") \
        < text.index("ConnectionRequestPassword = sandi-tr069") \
        < text.index("=== Isi file lengkap apa adanya ===")
    # Full file still follows the summary.
    assert "<WANPPPConnection" in text


def test_summary_categories_fiberhome_uci():
    uci = (
        "config interface 'InternetGatewayDevice__WANDevice__1__"
        "WANConnectionDevice__2__WANPPPConnection__1__'\n"
        "\toption VLANID '200'\n"
        "\toption ConnectionType 'IP_Routed'\n"
        "\toption Username 'pelanggan02'\n"
        "\toption Password 'sandi-pppoe'\n"
        "config interface 'InternetGatewayDevice__DeviceInfo__"
        "X_FH_ServiceManage__'\n"
        "\toption SshUserName 'sshuser'\n"
        "\toption SshPassword 'sandi-ssh'\n"
    ).encode()
    doc = read_config(uci, name="usrconfig_conf", brand="fiberhome")
    text = doc.text
    assert text.index("--- WAN Info ---") < text.index("VLANID = 200") \
        < text.index("--- PPPoE Info ---") \
        < text.index("Username = pelanggan02") \
        < text.index("--- Telnet/SSH Info ---") \
        < text.index("SshUserName = sshuser")
