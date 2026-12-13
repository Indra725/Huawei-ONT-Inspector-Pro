"""Universal ONT configuration reader (Huawei / ZTE / FiberHome).

Reads a configuration file the operator owns and returns its full contents
exactly as stored, with nothing hidden or censored. Supported containers:

* plain XML / text (``.xml``, ``.cfg``, ``.cnfg``, ``.html`` ...)
* Huawei encrypted ``hw_ctree`` backup (magic + CRC + salt, AES-256-CBC,
  HMAC-SHA256 trailer, gzip XML inside)
* FiberHome ``usrconfig_conf`` (incrementing XOR key, gzip, tar of UCI text)
* ZTE / Nokia ``.cfg`` (small header followed by a zlib stream of XML)
* raw gzip, raw zlib, tar archives
* anything else: hex dump plus printable strings, never an empty error

The brand argument is only a hint for labelling/order; detection always
tries every known container so a misnamed file still opens.
"""

from __future__ import annotations

import gzip
import hashlib
import html
import hmac
import io
import re
import tarfile
import zlib
from dataclasses import dataclass, field

BRANDS = ("auto", "huawei", "zte", "fiberhome")

_HUAWEI_MAGIC = b"\x01\x00\x00\x00"
_HUAWEI_SEED = b"hex:13395537D2730554A176799F6D56A239"


@dataclass
class ConfigDocument:
    brand: str
    format_label: str
    text: str
    notes: list[str] = field(default_factory=list)
    xml_text: str | None = None

    def render(self, name: str = "") -> str:
        lines = []
        if name:
            lines.append(f"File: {name}")
        lines.append(f"Merek terdeteksi: {self.brand}")
        lines.append(f"Format: {self.format_label}")
        for note in self.notes:
            lines.append(f"Catatan: {note}")
        lines.append("=" * 60)
        lines.append(self.text)
        return "\n".join(lines)


# --------------------------------------------------------------------- AES
# Minimal pure-Python AES (128/192/256) block cipher, CBC decrypt/encrypt.
# Implemented here so the desktop build needs no extra crypto dependency.

def _gf_mul(a: int, b: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = ((a << 1) ^ 0x11B) & 0xFF if a & 0x80 else (a << 1) & 0xFF
        b >>= 1
    return result


def _build_sboxes() -> tuple[list[int], list[int]]:
    sbox = [0] * 256
    inv = [0] * 256
    p = q = 1
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= (q << 1) & 0xFF
        q ^= (q << 2) & 0xFF
        q ^= (q << 4) & 0xFF
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        xformed = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ \
            ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4)) ^ 0x63
        sbox[p] = xformed & 0xFF
        inv[xformed & 0xFF] = p
        if p == 1:
            break
    sbox[0] = 0x63
    inv[0x63] = 0
    return sbox, inv


_SBOX, _INV_SBOX = _build_sboxes()
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36,
         0x6C, 0xD8, 0xAB, 0x4D]


def _expand_key(key: bytes) -> list[bytes]:
    nk = len(key) // 4
    nr = nk + 6
    words = [list(key[i * 4:(i + 1) * 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        temp = list(words[i - 1])
        if i % nk == 0:
            temp = temp[1:] + temp[:1]
            temp = [_SBOX[b] for b in temp]
            temp[0] ^= _RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            temp = [_SBOX[b] for b in temp]
        words.append([words[i - nk][j] ^ temp[j] for j in range(4)])
    return [bytes(b for word in words[r * 4:(r + 1) * 4] for b in word)
            for r in range(nr + 1)]


def _shift_rows(s: list[int], inverse: bool) -> list[int]:
    out = [0] * 16
    for row in range(4):
        for col in range(4):
            src_col = (col - row) % 4 if inverse else (col + row) % 4
            out[col * 4 + row] = s[src_col * 4 + row]
    return out


def _mix_columns(s: list[int], inverse: bool) -> list[int]:
    out = [0] * 16
    for col in range(4):
        a = s[col * 4:(col + 1) * 4]
        if inverse:
            out[col * 4 + 0] = _gf_mul(a[0], 14) ^ _gf_mul(a[1], 11) ^ _gf_mul(a[2], 13) ^ _gf_mul(a[3], 9)
            out[col * 4 + 1] = _gf_mul(a[0], 9) ^ _gf_mul(a[1], 14) ^ _gf_mul(a[2], 11) ^ _gf_mul(a[3], 13)
            out[col * 4 + 2] = _gf_mul(a[0], 13) ^ _gf_mul(a[1], 9) ^ _gf_mul(a[2], 14) ^ _gf_mul(a[3], 11)
            out[col * 4 + 3] = _gf_mul(a[0], 11) ^ _gf_mul(a[1], 13) ^ _gf_mul(a[2], 9) ^ _gf_mul(a[3], 14)
        else:
            out[col * 4 + 0] = _gf_mul(a[0], 2) ^ _gf_mul(a[1], 3) ^ a[2] ^ a[3]
            out[col * 4 + 1] = a[0] ^ _gf_mul(a[1], 2) ^ _gf_mul(a[2], 3) ^ a[3]
            out[col * 4 + 2] = a[0] ^ a[1] ^ _gf_mul(a[2], 2) ^ _gf_mul(a[3], 3)
            out[col * 4 + 3] = _gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ _gf_mul(a[3], 2)
    return out


def _aes_block(block: bytes, round_keys: list[bytes], inverse: bool) -> bytes:
    nr = len(round_keys) - 1
    state = [b ^ k for b, k in zip(block, round_keys[nr if inverse else 0])]
    rounds = range(nr - 1, 0, -1) if inverse else range(1, nr)
    for rnd in rounds:
        if inverse:
            state = _shift_rows(state, True)
            state = [_INV_SBOX[b] for b in state]
            state = [b ^ k for b, k in zip(state, round_keys[rnd])]
            state = _mix_columns(state, True)
        else:
            state = [_SBOX[b] for b in state]
            state = _shift_rows(state, False)
            state = _mix_columns(state, False)
            state = [b ^ k for b, k in zip(state, round_keys[rnd])]
    if inverse:
        state = _shift_rows(state, True)
        state = [_INV_SBOX[b] for b in state]
        state = [b ^ k for b, k in zip(state, round_keys[0])]
    else:
        state = [_SBOX[b] for b in state]
        state = _shift_rows(state, False)
        state = [b ^ k for b, k in zip(state, round_keys[nr])]
    return bytes(state)


def aes_cbc_crypt(data: bytes, key: bytes, iv: bytes, *, decrypt: bool) -> bytes:
    if len(data) % 16:
        raise ValueError("AES-CBC data must be a multiple of 16 bytes")
    round_keys = _expand_key(key)
    out = bytearray()
    previous = iv
    for offset in range(0, len(data), 16):
        block = data[offset:offset + 16]
        if decrypt:
            plain = _aes_block(block, round_keys, True)
            out += bytes(p ^ c for p, c in zip(plain, previous))
            previous = block
        else:
            mixed = bytes(p ^ c for p, c in zip(block, previous))
            cipher = _aes_block(mixed, round_keys, False)
            out += cipher
            previous = cipher
    return bytes(out)


def aes_ecb_crypt(data: bytes, key: bytes, *, decrypt: bool) -> bytes:
    if len(data) % 16:
        raise ValueError("AES-ECB data must be a multiple of 16 bytes")
    round_keys = _expand_key(key)
    return b"".join(
        _aes_block(data[i:i + 16], round_keys, decrypt)
        for i in range(0, len(data), 16))


# ------------------------------------------------------- credential decrypt
# Values are shown exactly as stored AND, where a known scheme applies,
# decrypted to plain text beside the original. Nothing is censored.

_HUAWEI_DOLLAR2_KEY = bytes.fromhex(
    "6fc6e3436a53b6310dc09a475494ac774e7afb21b9e58fc8e58b5660e48e2498")
_FIBERHOME_AES_KEY = b"ABCDEFGHIJKLMNOP"


def _b93_decode(body: str) -> bytes:
    out = bytearray()
    for i in range(0, len(body), 5):
        value = 0
        for j, ch in enumerate(body[i:i + 5]):
            digit = 0x1E if ch == "~" else ord(ch) - 0x21
            if not 0 <= digit < 93:
                raise ValueError("base-93 digit out of range")
            value += digit * (93 ** j)
        out += value.to_bytes(4, "little")
    return bytes(out)


def huawei_dollar2_decrypt(value: str) -> str | None:
    """Decrypt a Huawei $2 (PassMode 2) value; None if it does not fit."""
    # In the XML the base-93 body may contain < > & " ' escaped as
    # &lt; &gt; &amp; &quot; &apos; (or numeric entities); unescape first,
    # otherwise the body length is not a multiple of 5 and decoding fails.
    text = html.unescape(value.strip())
    if not text.startswith("$2"):
        return None
    # Strip exactly one trailing "$" terminator; a body that itself ends
    # in "$" therefore shows as "$$" and must keep its final digit.
    body = text[2:-1] if text.endswith("$") and len(text) > 3 else text[2:]
    if not body or len(body) % 5:
        return None
    try:
        raw = _b93_decode(body)
        if len(raw) < 32 or (len(raw) - 16) % 16:
            return None
        iv, ciphertext = raw[-16:], raw[:-16]
        plain = aes_cbc_crypt(ciphertext, _HUAWEI_DOLLAR2_KEY, iv, decrypt=True)
        decoded = plain.rstrip(b"\x00").decode("utf-8")
    except (ValueError, UnicodeDecodeError, OverflowError):
        return None
    if not decoded or any(ord(c) < 0x20 for c in decoded):
        return None
    return decoded


def fiberhome_aes_decrypt(value: str) -> str | None:
    """Decrypt a FiberHome hex AES-ECB value (username / PPPoE / WiFi key)."""
    text = value.strip()
    if len(text) < 32 or len(text) % 32 or not re.fullmatch(r"[0-9a-fA-F]+", text):
        return None
    try:
        plain = aes_ecb_crypt(bytes.fromhex(text), _FIBERHOME_AES_KEY, decrypt=True)
        decoded = plain.rstrip(b"\x00").decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    if not decoded or any(ord(c) < 0x20 for c in decoded):
        return None
    return decoded


_CRED_ATTR = re.compile(
    r"(user_?name|user_?id|password|passwd|presharedkey|psk|secret|ssid|"
    r"wpa.*key|key|auth.*pass)", re.IGNORECASE)
_PASS_ATTR = re.compile(r"(password|passwd|presharedkey|psk|secret|key)", re.IGNORECASE)
_USER_ATTR = re.compile(r"(user_?name|user_?id)", re.IGNORECASE)


def _looks_encrypted(value: str) -> bool:
    """True for Huawei $2 or FiberHome hex AES-ECB (multiple of 32 hex)."""
    text = value.strip()
    return text.startswith("$2") or (
        len(text) >= 32 and len(text) % 32 == 0
        and re.fullmatch(r"[0-9a-fA-F]+", text) is not None)


def _decrypt_value(value: str, context: str,
                   key: str = "") -> tuple[str, str] | None:
    """Return (plain, label) for a stored credential value, if decryptable.

    FiberHome stores usernames (PPPoE Username, SshUserName,
    TelnetUserName, ...) with the same hex AES-ECB scheme as passwords,
    so username/userid fields are decrypted too, not only password/key.
    """
    noun = "username" if _USER_ATTR.search(key) else "sandi"
    plain = huawei_dollar2_decrypt(value)
    if plain is not None:
        if re.fullmatch(r"[0-9a-f]{64}", plain) and re.search(
                r"userinfo|webuser|cliuser|salt|passmode", context, re.IGNORECASE):
            return plain, ("hash akun web (SHA256 dari hex MD5 sandi) "
                           "hasil dekripsi $2, bukan sandi polos")
        return plain, f"{noun} polos hasil dekripsi Huawei $2"
    plain = fiberhome_aes_decrypt(value)
    if plain is not None:
        return plain, f"{noun} polos hasil dekripsi FiberHome AES-ECB"
    return None


def _credential_line(prefix: str, key: str, value: str, context: str) -> str:
    line = f"{prefix}{key} = {value}"
    # Password/key fields are always annotated; username/userid fields
    # only when the stored value looks encrypted, so plain usernames
    # keep their existing display.
    if value and (_PASS_ATTR.search(key)
                  or (_USER_ATTR.search(key) and _looks_encrypted(value))):
        decrypted = _decrypt_value(value, context, key)
        if decrypted:
            line += f"  ->  {decrypted[1]}: {decrypted[0]}"
        elif value.startswith("$2"):
            line += "  ->  (format $2 tidak berhasil didekripsi)"
        elif _looks_encrypted(value):
            line += "  ->  (format hex AES-ECB tidak berhasil didekripsi)"
        else:
            line += "  ->  (tersimpan polos seperti di file)"
    return line


# Summary categories, in display order.
SUMMARY_CATEGORIES = (
    "WAN Info", "PPPoE Info", "WiFi Info", "Telnet/SSH Info",
    "Web Admin Info", "Lainnya",
)

# Non-credential WAN fields worth surfacing in the WAN Info category.
_WAN_ATTR = re.compile(
    r"(vlan|connectiontype|servicelist|upstream|wanaccesstype|nat|"
    r"laninterface|binding|wan.*name|name.*wan)", re.IGNORECASE)


def _category(context: str, key: str) -> str:
    ctx = (context + " " + key).lower()
    if (_WAN_ATTR.search(key) or key.lower() in ("name", "enable", "method")) \
            and not _CRED_ATTR.search(key):
        return "WAN Info"
    if "pppoe" in ctx or "wanppp" in ctx or (
            "wan" in ctx and _USER_ATTR.search(key)):
        return "PPPoE Info"
    if re.search(r"telnet|ssh|cliuser|clitelnet|maintainaccount|"
                 r"servicemanage", ctx):
        return "Telnet/SSH Info"
    if re.search(r"webuser|web_user|appremotemanage|localuser|"
                 r"localadmin|x_fh_userinfo|(?<!cli)userinfo", ctx):
        return "Web Admin Info"
    if re.search(r"wlan|wifi|ssid|preshared|wep|wps|radius|keypassphrase",
                 ctx):
        return "WiFi Info"
    if "wan" in ctx or _WAN_ATTR.search(key):
        return "WAN Info"
    return "Lainnya"


def credential_summary(text: str) -> str:
    """Categorised original -> decrypted listing, full file follows."""
    grouped: dict[str, list[str]] = {name: [] for name in SUMMARY_CATEGORIES}
    seen: set[str] = set()

    def add(context: str, key: str, line: str) -> None:
        if line not in seen:
            seen.add(line)
            grouped[_category(context, key)].append(line)

    # XML-style tags with attributes (Huawei / ZTE / Nokia).
    for tag_match in re.finditer(r"<([A-Za-z0-9_:\.\-]+)([^<>]*)>", text):
        tag, attr_text = tag_match.group(1), tag_match.group(2)
        attrs = re.findall(r'([A-Za-z0-9_:\.\-]+)\s*=\s*"([^"]*)"', attr_text)
        attrs += [(k, v) for k, v in
                  re.findall(r"([A-Za-z0-9_:\.\-]+)\s*=\s*'([^']*)'", attr_text)
                  if k not in dict(attrs)]
        context = tag + " " + " ".join(k for k, _v in attrs)
        interesting = [(k, v) for k, v in attrs
                       if _CRED_ATTR.search(k) or _WAN_ATTR.search(k)
                       or ("wan" in context.lower()
                           and k.lower() in ("name", "enable"))]
        for key, value in interesting:
            add(context, key,
                _credential_line(f"[{tag}] ", key, value, context))

    # UCI-style options (FiberHome usrconfig) and key=value lines (ZTE).
    section = ""
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        header = re.match(r"config\s+(\S+)(?:\s+'([^']*)')?", stripped)
        if header:
            section = " ".join(g for g in header.groups() if g)
            continue
        option = re.match(r"option\s+(\S+)\s+'([^']*)'", stripped)
        pair = option or re.match(r"([A-Za-z0-9_\.\-]+)\s*=\s*'?([^'\s]+)'?", stripped)
        if not pair:
            continue
        key, value = pair.group(1), pair.group(2)
        if not (_CRED_ATTR.search(key) or _WAN_ATTR.search(key)
                or ("wan" in section.lower()
                    and key.lower() in ("name", "enable", "method"))):
            continue
        where = f"[{section}] " if section and option else ""
        add(section + " " + key, key,
            _credential_line(where, key, value, section + " " + key))

    # FiberHome Web Admin forensics: UCI_NULL / hash / not-found verdict
    # belongs in the Web Admin Info category, never a guessed password.
    if re.search(r"x_fh_userinfo|usrconfig|fiberhome", text, re.IGNORECASE):
        from .fiberhome_webadmin_forensics import analyze_text
        grouped["Web Admin Info"] += analyze_text(text).render().splitlines()
    if not any(grouped.values()):
        return ""
    lines = ["=== Ringkasan Config (nilai asli di file -> hasil dekripsi) ==="]
    for name in SUMMARY_CATEGORIES:
        if grouped[name]:
            lines.append(f"--- {name} ---")
            lines += grouped[name]
    lines.append("=== Isi file lengkap apa adanya ===")
    return "\n".join(lines) + "\n"


def _with_credential_summary(document: ConfigDocument) -> ConfigDocument:
    if document.brand == "Windows PE":
        return document
    summary = credential_summary(document.text)
    if summary and not document.text.startswith("=== Ringkasan Config"):
        document.text = summary + document.text
    return document


# ------------------------------------------------------------------ helpers

def _decode_text(data: bytes) -> str | None:
    """Return text if the payload is (mostly) printable, else None."""
    if not data:
        return ""
    for encoding in ("utf-8", "utf-16-le"):
        try:
            text = data.decode(encoding)
        except UnicodeDecodeError:
            continue
        printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
        if printable / max(len(text), 1) > 0.92:
            return text
    return None


def _looks_like_xml(text: str) -> bool:
    stripped = text.lstrip("\ufeff \t\r\n")
    return stripped.startswith("<") and ">" in stripped[:4096]


def _hex_and_strings(data: bytes) -> str:
    lines = [f"Ukuran: {len(data)} byte", "", "--- Teks terbaca (strings) ---"]
    strings = re.findall(rb"[\x20-\x7e]{4,}", data)
    lines += [s.decode("ascii") for s in strings] or ["(tidak ada)"]
    lines += ["", "--- Hex dump ---"]
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:08x}  {hex_part:<47}  {ascii_part}")
    return "\n".join(lines)


def _tar_text(data: bytes) -> str | None:
    try:
        archive = tarfile.open(fileobj=io.BytesIO(data))
        members = [m for m in archive.getmembers() if m.isfile()]
    except tarfile.TarError:
        return None
    if not members:
        return None
    parts = []
    for member in members:
        handle = archive.extractfile(member)
        content = handle.read() if handle else b""
        text = _decode_text(content)
        parts.append(f"===== {member.name} ({len(content)} byte) =====")
        parts.append(text if text is not None else _hex_and_strings(content))
    return "\n".join(parts)


def _unwrap(data: bytes, depth: int = 0) -> tuple[str, str] | None:
    """Try gzip/zlib/tar/text layers. Returns (format_label, text)."""
    if depth > 4 or not data:
        return None
    if data.startswith(b"\x1f\x8b"):
        try:
            inner = gzip.decompress(data)
        except OSError:
            inner = None
        if inner is not None:
            nested = _unwrap(inner, depth + 1)
            if nested:
                return (f"gzip -> {nested[0]}", nested[1])
            return ("gzip", _hex_and_strings(inner))
    tar = _tar_text(data)
    if tar is not None:
        return ("tar", tar)
    text = _decode_text(data)
    if text is not None and text.strip():
        return ("XML" if _looks_like_xml(text) else "teks", text)
    return None


# ------------------------------------------------------------------- brands

def _read_huawei(data: bytes) -> ConfigDocument | None:
    if len(data) < 8 + 16 + 16 + 32 or not data.startswith(_HUAWEI_MAGIC):
        return None
    salt = data[8:24]
    ciphertext = data[24:-32]
    trailer = data[-32:]
    if not ciphertext or len(ciphertext) % 16:
        return None
    key = salt + bytes(16)
    for _ in range(8192):
        key = hashlib.sha256(key + _HUAWEI_SEED).digest()
    notes = []
    expected = hmac.new(key, ciphertext, hashlib.sha256).digest()
    notes.append("HMAC-SHA256 cocok" if hmac.compare_digest(expected, trailer)
                 else "HMAC-SHA256 tidak cocok (file mungkin rusak/dimodifikasi)")
    try:
        plain = aes_cbc_crypt(ciphertext, key, salt, decrypt=True)
        trim = 16 - (salt[15] & 0x0F)
        xml_bytes = gzip.decompress(plain[:-trim] if trim else plain)
    except (ValueError, OSError):
        return None
    text = _decode_text(xml_bytes)
    if text is None:
        return None
    return ConfigDocument(
        brand="Huawei",
        format_label="hw_ctree terenkripsi (AES-256-CBC + HMAC, gzip XML)",
        text=text, notes=notes,
        xml_text=text if _looks_like_xml(text) else None,
    )


def _read_fiberhome(data: bytes) -> ConfigDocument | None:
    # XOR key increments by 1 per byte; known start keys 0x27 / 0x28, but
    # scan every start key that would produce a gzip header.
    candidates = []
    if len(data) > 2:
        start = data[0] ^ 0x1F
        if (data[1] ^ ((start + 1) & 0xFF)) == 0x8B:
            candidates.append(start)
    for start in (0x27, 0x28):
        if start not in candidates:
            candidates.append(start)
    for start in candidates:
        decoded = bytes(b ^ ((start + i) & 0xFF) for i, b in enumerate(data))
        if not decoded.startswith(b"\x1f\x8b"):
            continue
        try:
            inner = gzip.decompress(decoded)
        except OSError:
            continue
        nested = _unwrap(inner)
        if nested:
            return ConfigDocument(
                brand="FiberHome",
                format_label=f"usrconfig XOR 0x{start:02x} -> gzip -> {nested[0]}",
                text=nested[1],
                xml_text=nested[1] if _looks_like_xml(nested[1]) else None,
            )
    return None


def _read_zlib_header(data: bytes) -> ConfigDocument | None:
    """ZTE/Nokia .cfg: small binary header, then a zlib stream."""
    for offset in range(0, min(65, len(data) - 2)):
        if data[offset] & 0x0F != 8:  # zlib CMF low nibble = deflate
            continue
        try:
            inner = zlib.decompress(data[offset:])
        except zlib.error:
            continue
        nested = _unwrap(inner)
        if nested:
            label = "zlib" if offset == 0 else f"header {offset} byte + zlib"
            return ConfigDocument(
                brand="ZTE/Nokia",
                format_label=f"{label} -> {nested[0]}",
                text=nested[1],
                xml_text=nested[1] if _looks_like_xml(nested[1]) else None,
            )
    return None


def read_config(data: bytes, *, name: str = "", brand: str = "auto") -> ConfigDocument:
    """Read any supported ONT configuration; never returns empty-handed."""
    payload = bytes(data)
    hint = (brand or "auto").lower()
    if hint not in BRANDS:
        hint = "auto"
    if not payload:
        return ConfigDocument(hint, "file kosong", "(file kosong)")

    pe = analyze_pe(payload)
    if pe is not None:
        return pe

    attempts = {
        "huawei": [_read_huawei, _read_fiberhome, _read_zlib_header],
        "fiberhome": [_read_fiberhome, _read_huawei, _read_zlib_header],
        "zte": [_read_zlib_header, _read_huawei, _read_fiberhome],
        "auto": [_read_huawei, _read_fiberhome, _read_zlib_header],
    }[hint]
    for attempt in attempts:
        document = attempt(payload)
        if document is not None:
            if hint != "auto" and document.brand.lower() not in hint:
                document.notes.append(
                    f"pilihan merek {hint}, tetapi isi file terdeteksi {document.brand}")
            return _with_credential_summary(document)

    nested = _unwrap(payload)
    if nested:
        label, text = nested
        detected = {"huawei": "Huawei", "zte": "ZTE", "fiberhome": "FiberHome"}.get(
            hint, "Umum")
        return _with_credential_summary(ConfigDocument(
            brand=detected, format_label=label, text=text,
            xml_text=text if _looks_like_xml(text) else None,
        ))

    return ConfigDocument(
        brand={"huawei": "Huawei", "zte": "ZTE", "fiberhome": "FiberHome"}.get(hint, "Umum"),
        format_label="biner tidak dikenali (hex + teks terbaca)",
        text=_hex_and_strings(payload),
        notes=["format kontainer tidak dikenali; isi ditampilkan apa adanya"],
    )


# ----------------------------------------------------------------------- PE

def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    import math
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts if c)


_PE_MACHINES = {0x14C: "x86 (I386)", 0x8664: "x64 (AMD64)", 0x1C0: "ARM",
                0xAA64: "ARM64", 0x200: "IA64"}
_PE_MARKERS = [
    (b"PyInstaller", "PyInstaller"),
    (b"pyi-", "PyInstaller"),
    (b"MEI", "PyInstaller (MEI archive)"),
    (b"Go build", "Go"),
    (b"runtime.gopark", "Go"),
    (b"UPX!", "UPX packer"),
    (b"UPX0", "UPX packer"),
    (b"mscoree.dll", ".NET"),
    (b"_CorExeMain", ".NET"),
    (b"BSJB", ".NET metadata"),
    (b"Qt6Core", "Qt6"),
    (b"Qt5Core", "Qt5"),
    (b"electron", "Electron"),
    (b"NSIS", "NSIS installer"),
    (b"Inno Setup", "Inno Setup installer"),
]


def _pe_cstring(data: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset)
    if end < 0:
        end = len(data)
    return data[offset:end].decode("ascii", errors="replace")


def analyze_pe(data: bytes) -> ConfigDocument | None:
    """Structural analysis of a Windows PE (.exe/.dll) file, shown as-is."""
    import datetime
    import struct

    if len(data) < 0x40 or not data.startswith(b"MZ"):
        return None
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        return None
    coff = pe_off + 4
    machine, n_sections, timestamp, _sym, _nsym, opt_size, characteristics = \
        struct.unpack_from("<HHIIIHH", data, coff)
    opt = coff + 20
    if opt + opt_size > len(data) or opt_size < 96:
        return None
    magic = struct.unpack_from("<H", data, opt)[0]
    is64 = magic == 0x20B
    entry = struct.unpack_from("<I", data, opt + 16)[0]
    if is64:
        image_base = struct.unpack_from("<Q", data, opt + 24)[0]
        n_dirs_off = opt + 108
        dirs_off = opt + 112
    else:
        image_base = struct.unpack_from("<I", data, opt + 28)[0]
        n_dirs_off = opt + 92
        dirs_off = opt + 96
    subsystem = struct.unpack_from("<H", data, opt + 68)[0] if opt_size > 70 else 0
    n_dirs = struct.unpack_from("<I", data, n_dirs_off)[0] if opt + opt_size >= n_dirs_off + 4 else 0

    def directory(index: int) -> tuple[int, int]:
        if index >= n_dirs:
            return (0, 0)
        off = dirs_off + index * 8
        if off + 8 > opt + opt_size:
            return (0, 0)
        return struct.unpack_from("<II", data, off)

    sections = []
    sec_off = opt + opt_size
    for i in range(n_sections):
        off = sec_off + i * 40
        if off + 40 > len(data):
            break
        name = data[off:off + 8].split(b"\x00")[0].decode("ascii", errors="replace")
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        sections.append((name, vsize, vaddr, raw_size, raw_ptr))

    def rva_to_off(rva: int) -> int | None:
        for _name, vsize, vaddr, raw_size, raw_ptr in sections:
            span = max(vsize, raw_size)
            if vaddr <= rva < vaddr + span:
                return raw_ptr + (rva - vaddr)
        return rva if rva < len(data) else None

    lines = ["=== Analisis PE (EXE/DLL) ==="]
    lines.append(f"Ukuran file: {len(data)} byte")
    lines.append(f"Machine: 0x{machine:04x} {_PE_MACHINES.get(machine, '')}")
    lines.append(f"Format: {'PE32+ (64-bit)' if is64 else 'PE32 (32-bit)'}")
    try:
        stamp = datetime.datetime.fromtimestamp(timestamp, datetime.timezone.utc)
        lines.append(f"Timestamp: {timestamp} ({stamp.isoformat()})")
    except (OverflowError, OSError, ValueError):
        lines.append(f"Timestamp: {timestamp}")
    lines.append(f"Entry point RVA: 0x{entry:x}")
    lines.append(f"Image base: 0x{image_base:x}")
    lines.append(f"Subsystem: {subsystem} ({'GUI' if subsystem == 2 else 'Console' if subsystem == 3 else 'lainnya'})")
    lines.append(f"Characteristics: 0x{characteristics:04x}")
    lines.append("")
    lines.append(f"--- Section ({len(sections)}) ---")
    for name, vsize, vaddr, raw_size, raw_ptr in sections:
        blob = data[raw_ptr:raw_ptr + raw_size]
        lines.append(
            f"{name:<10} VA=0x{vaddr:x} vsize={vsize} raw={raw_size} "
            f"offset=0x{raw_ptr:x} entropy={_entropy(blob):.2f}")

    # Imports
    imp_rva, _imp_size = directory(1)
    lines.append("")
    lines.append("--- Import DLL & fungsi ---")
    imported = 0
    if imp_rva:
        off = rva_to_off(imp_rva)
        thunk_size = 8 if is64 else 4
        fmt = "<Q" if is64 else "<I"
        ordinal_flag = 1 << (63 if is64 else 31)
        while off is not None and off + 20 <= len(data):
            oft, _ts, _fwd, name_rva, ft = struct.unpack_from("<IIIII", data, off)
            if oft == 0 and name_rva == 0 and ft == 0:
                break
            dll = _pe_cstring(data, rva_to_off(name_rva) or -1)
            lines.append(f"[{dll}]")
            thunk_off = rva_to_off(oft or ft)
            guard = 0
            while thunk_off is not None and thunk_off + thunk_size <= len(data) and guard < 4096:
                value = struct.unpack_from(fmt, data, thunk_off)[0]
                if value == 0:
                    break
                if value & ordinal_flag:
                    lines.append(f"  ordinal {value & 0xFFFF}")
                else:
                    hint_off = rva_to_off(value & 0x7FFFFFFF)
                    lines.append(f"  {_pe_cstring(data, (hint_off or 0) + 2)}")
                imported += 1
                thunk_off += thunk_size
                guard += 1
            off += 20
    if not imported:
        lines.append("(tidak ada import terbaca)")

    # Exports
    exp_rva, _exp_size = directory(0)
    lines.append("")
    lines.append("--- Export ---")
    exported = 0
    if exp_rva:
        off = rva_to_off(exp_rva)
        if off is not None and off + 40 <= len(data):
            (_chars, _ts, _maj, _min, name_rva, base, n_funcs,
             n_names, _addr_funcs, addr_names, _addr_ord) = \
                struct.unpack_from("<IIHHIIIIIII", data, off)
            dll_name = _pe_cstring(data, rva_to_off(name_rva) or -1)
            lines.append(f"Nama DLL: {dll_name}, ordinal base {base}, "
                         f"{n_funcs} fungsi, {n_names} nama")
            names_off = rva_to_off(addr_names)
            for i in range(min(n_names, 4096)):
                if names_off is None or names_off + i * 4 + 4 > len(data):
                    break
                fn_rva = struct.unpack_from("<I", data, names_off + i * 4)[0]
                lines.append(f"  {_pe_cstring(data, rva_to_off(fn_rva) or -1)}")
                exported += 1
    if not exported:
        lines.append("(tidak ada export)")

    # Resources summary (directory entry only)
    res_rva, res_size = directory(2)
    lines.append("")
    lines.append("--- Resource ---")
    lines.append(f"RVA=0x{res_rva:x} ukuran={res_size} byte" if res_rva
                 else "(tidak ada resource directory)")

    # Runtime / packer markers
    found = sorted({label for marker, label in _PE_MARKERS if marker in data})
    lines.append("")
    lines.append("--- Deteksi runtime/packer ---")
    lines.append(", ".join(found) if found else "(tidak terdeteksi marker umum)")

    # Strings
    ascii_strings = [s.decode("ascii") for s in re.findall(rb"[\x20-\x7e]{5,}", data)]
    utf16_strings = [s.decode("utf-16-le") for s in
                     re.findall(rb"(?:[\x20-\x7e]\x00){5,}", data)]
    lines.append("")
    lines.append(f"--- String ASCII ({len(ascii_strings)}) ---")
    lines += ascii_strings
    lines.append("")
    lines.append(f"--- String UTF-16 ({len(utf16_strings)}) ---")
    lines += utf16_strings

    return ConfigDocument(
        brand="Windows PE",
        format_label="Executable PE (.exe/.dll)",
        text="\n".join(lines),
    )
