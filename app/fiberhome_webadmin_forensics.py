"""FiberHome Web Admin credential forensics.

Analyses a FiberHome backup (incrementing-XOR -> gzip -> tar, plain
gzip/tar, or plain UCI/XML text) and reports what Web Admin account
evidence is actually present in the backup.

Honesty rules (master prompt):
* ``UCI_NULL`` is a placeholder, not an empty password and not proof
  that no account exists.
* No guessing, no dictionary/brute force, no MAC-derived passwords,
  no authentication bypass, no exploitation.
* Recovery only from data really present in the backup.
* Missing data -> ``NOT FOUND IN AVAILABLE BACKUP``.
* Unrecoverable hash -> ``HASH DETECTED — ORIGINAL PASSWORD NOT RECOVERABLE``.
"""
from __future__ import annotations

import gzip
import io
import re
import tarfile
from dataclasses import dataclass, field

STATUSES = ("FOUND", "DECRYPTED", "HASH DETECTED", "UCI_NULL",
            "NOT FOUND", "NOT VERIFIED")

NOT_FOUND_MSG = "NOT FOUND IN AVAILABLE BACKUP"
HASH_MSG = "HASH DETECTED — ORIGINAL PASSWORD NOT RECOVERABLE"

# Sections that describe the Web Admin / local web account.
_WEBADMIN_SECTION = re.compile(
    r"x_fh_userinfo|webuser|web_user|webadmin|web_admin|localuser|"
    r"localadmin|appremotemanage|httpuser|adminaccount|useraccount",
    re.IGNORECASE)
# Alternative authentication sections worth reporting as related evidence.
_ALT_SECTION = re.compile(
    r"clitelnet|cliuser|maintainaccount|servicemanage|managementserver|"
    r"tr-?069|cwmp|ssh|telnet", re.IGNORECASE)
_USER_KEY = re.compile(r"^(user_?name|user_?id|admin_?user|login_?name)$",
                       re.IGNORECASE)
_PASS_KEY = re.compile(
    r"^(password|passwd|admin_?password|login_?password|web_?password)$",
    re.IGNORECASE)
_HASH_PATTERNS = (
    (re.compile(r"^\$[1256ayb]\$"), "crypt-style hash"),
    (re.compile(r"^[0-9a-fA-F]{32}$"), "kemungkinan hash MD5 (32 hex)"),
    (re.compile(r"^[0-9a-fA-F]{40}$"), "kemungkinan hash SHA-1 (40 hex)"),
    (re.compile(r"^[0-9a-fA-F]{64}$"), "kemungkinan hash SHA-256 (64 hex)"),
    (re.compile(r"^[0-9a-fA-F]{128}$"), "kemungkinan hash SHA-512 (128 hex)"),
)


@dataclass
class AccountFinding:
    source_file: str
    section: str
    username: str = ""
    username_status: str = "NOT FOUND"
    password_status: str = "NOT FOUND"
    password_value: str = ""          # plain/decrypted only, never a guess
    stored_format: str = "tidak ada"
    evidence: str = ""
    certainty: str = "rendah"


@dataclass
class ForensicsReport:
    vendor: str = "FiberHome"
    model: str = "tidak diketahui dari backup"
    firmware: str = "tidak diketahui dari backup"
    source_name: str = ""
    container: str = "tidak dikenali"
    files_analyzed: list[str] = field(default_factory=list)
    findings: list[AccountFinding] = field(default_factory=list)
    related_sections: list[str] = field(default_factory=list)
    status: str = "NOT FOUND"
    message: str = NOT_FOUND_MSG
    certainty: str = "rendah"
    notes: list[str] = field(default_factory=list)

    def render(self) -> str:
        lines = [
            "--- Web Admin Credential Analysis (forensik) ---",
            f"Vendor: {self.vendor}",
            f"Model: {self.model}",
            f"Firmware: {self.firmware}",
            f"File sumber: {self.source_name or '(tanpa nama)'}",
            f"Kontainer: {self.container}",
            "File dianalisis: " + (", ".join(self.files_analyzed) or "(tidak ada)"),
        ]
        for f in self.findings:
            lines += [
                f"Section sumber: [{f.section}] di {f.source_file}",
                f"Username: {f.username or '(tidak ada)'} "
                f"[{f.username_status}]",
                f"Status password: {f.password_status}",
                f"Jenis enkripsi/format tersimpan: {f.stored_format}",
            ]
            if f.password_value:
                lines.append(f"Password terbaca: {f.password_value}")
            lines += [
                f"Bukti sumber data: {f.evidence}",
                f"Tingkat kepastian: {f.certainty}",
            ]
        if self.related_sections:
            lines.append("Section autentikasi terkait (bukan Web Admin): "
                         + "; ".join(self.related_sections))
        lines += [
            f"Status pemulihan: {self.status}",
            f"Kesimpulan: {self.message}",
            f"Tingkat kepastian keseluruhan: {self.certainty}",
        ]
        lines += [f"Catatan: {n}" for n in self.notes]
        return "\n".join(lines)


def _decode(data: bytes) -> str | None:
    for enc in ("utf-8", "utf-16-le"):
        try:
            text = data.decode(enc)
        except UnicodeDecodeError:
            continue
        printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
        if text and printable / len(text) > 0.92:
            return text
    return None


def _tar_members(data: bytes) -> list[tuple[str, bytes]] | None:
    try:
        archive = tarfile.open(fileobj=io.BytesIO(data))
        members = [m for m in archive.getmembers() if m.isfile()]
    except tarfile.TarError:
        return None
    if not members:
        return None
    out = []
    for m in members:
        handle = archive.extractfile(m)
        out.append((m.name, handle.read() if handle else b""))
    return out


def extract_backup_files(data: bytes) -> tuple[str, list[tuple[str, bytes]]]:
    """Return (container label, [(filename, content), ...])."""
    if not data:
        return "file kosong", []
    # FiberHome XOR with incrementing key -> gzip -> tar.
    candidates = []
    if len(data) > 2:
        start = data[0] ^ 0x1F
        if (data[1] ^ ((start + 1) & 0xFF)) == 0x8B:
            candidates.append(start)
    for start in (0x27, 0x28, 0x4A):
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
        members = _tar_members(inner)
        if members:
            return f"usrconfig XOR 0x{start:02x} -> gzip -> tar", members
        return f"usrconfig XOR 0x{start:02x} -> gzip", [("isi-gzip", inner)]
    if data.startswith(b"\x1f\x8b"):
        try:
            inner = gzip.decompress(data)
        except OSError:
            inner = None
        if inner is not None:
            members = _tar_members(inner)
            if members:
                return "gzip -> tar", members
            return "gzip", [("isi-gzip", inner)]
    members = _tar_members(data)
    if members:
        return "tar", members
    return "teks/konfigurasi polos", [("isi-file", data)]


def _sections(text: str) -> list[tuple[str, dict[str, str]]]:
    """Parse UCI sections, XML tags, and bare key=value groups."""
    sections: list[tuple[str, dict[str, str]]] = []
    current_name, current = "", {}
    for raw in text.splitlines():
        stripped = raw.strip()
        header = re.match(r"config\s+(\S+)(?:\s+'([^']*)')?", stripped)
        if header:
            if current:
                sections.append((current_name, current))
            current_name = " ".join(g for g in header.groups() if g)
            current = {}
            continue
        option = re.match(r"option\s+(\S+)\s+'([^']*)'", stripped)
        if option:
            current[option.group(1)] = option.group(2)
            continue
        pair = re.match(r"([A-Za-z0-9_\.\-]+)\s*=\s*'?([^'\s]+)'?", stripped)
        if pair and not stripped.startswith("<"):
            current[pair.group(1)] = pair.group(2)
    if current:
        sections.append((current_name, current))
    for tag_match in re.finditer(r"<([A-Za-z0-9_:\.\-]+)([^<>]*)>", text):
        attrs = dict(re.findall(r'([A-Za-z0-9_:\.\-]+)\s*=\s*"([^"]*)"',
                                tag_match.group(2)))
        if attrs:
            sections.append((tag_match.group(1), attrs))
    return sections


def _classify_password(value: str) -> tuple[str, str, str, str]:
    """Return (status, plain_or_empty, stored_format, certainty)."""
    text = value.strip()
    if text == "UCI_NULL":
        return "UCI_NULL", "", "placeholder UCI_NULL", "tinggi"
    if not text:
        return "NOT FOUND", "", "field kosong", "tinggi"
    # FiberHome hex AES-ECB (multiple of 32 hex) decrypts with the
    # documented config scheme; a 32/64-hex value that does NOT decrypt
    # to printable text is treated as a possible hash, never guessed.
    if len(text) >= 32 and len(text) % 32 == 0 and \
            re.fullmatch(r"[0-9a-fA-F]+", text):
        from .config_reader import fiberhome_aes_decrypt
        plain = fiberhome_aes_decrypt(text)
        if plain is not None:
            return "DECRYPTED", plain, "hex AES-ECB FiberHome", "tinggi"
        for pattern, label in _HASH_PATTERNS:
            if pattern.match(text):
                return "HASH DETECTED", "", label, "sedang"
        return "NOT VERIFIED", "", "hex tidak terdekripsi", "rendah"
    for pattern, label in _HASH_PATTERNS:
        if pattern.match(text):
            return "HASH DETECTED", "", label, "sedang"
    if text.startswith("$2"):
        from .config_reader import huawei_dollar2_decrypt
        plain = huawei_dollar2_decrypt(text)
        if plain is not None:
            return "DECRYPTED", plain, "Huawei $2", "tinggi"
        return "NOT VERIFIED", "", "format $2 tidak terdekripsi", "rendah"
    return "FOUND", text, "plaintext", "tinggi"


def analyze_backup(data: bytes, *, source_name: str = "") -> ForensicsReport:
    report = ForensicsReport(source_name=source_name)
    container, files = extract_backup_files(bytes(data))
    report.container = container
    if not files:
        report.notes.append("backup kosong atau rusak; tidak ada file dianalisis")
        return report
    for filename, content in files:
        report.files_analyzed.append(f"{filename} ({len(content)} byte)")
        text = _decode(content)
        if text is None:
            report.notes.append(f"{filename}: biner, tidak ada section terbaca")
            continue
        for key in ("model", "ModelName", "ProductName"):
            m = re.search(rf"{key}\D{{0,20}}([A-Za-z0-9\-]+)", text)
            if m and report.model.startswith("tidak diketahui"):
                report.model = m.group(1)
        m = re.search(r"(RP\d{4}|V\d+R\d+[A-Za-z0-9]*)", text)
        if m and report.firmware.startswith("tidak diketahui"):
            report.firmware = m.group(1)
        for section, options in _sections(text):
            if _ALT_SECTION.search(section) and not _WEBADMIN_SECTION.search(section):
                label = f"[{section}] di {filename}"
                if label not in report.related_sections:
                    report.related_sections.append(label)
                continue
            if not _WEBADMIN_SECTION.search(section):
                continue
            finding = AccountFinding(source_file=filename, section=section)
            for key, value in options.items():
                if _USER_KEY.match(key):
                    if value.strip() == "UCI_NULL":
                        finding.username_status = "UCI_NULL"
                        finding.evidence += f"{key}=UCI_NULL; "
                    elif value.strip():
                        status, plain, _fmt, _c = _classify_password(value)
                        finding.username = plain or value.strip()
                        finding.username_status = (
                            "DECRYPTED" if status == "DECRYPTED" else "FOUND")
                        finding.evidence += f"{key} tersimpan di section ini; "
                elif _PASS_KEY.match(key):
                    (finding.password_status, finding.password_value,
                     finding.stored_format, finding.certainty) = \
                        _classify_password(value)
                    finding.evidence += f"{key} tersimpan di section ini; "
            if not finding.evidence:
                finding.evidence = "section akun ditemukan tanpa field UserId/Password"
                finding.password_status = "NOT FOUND"
            report.findings.append(finding)

    # Overall verdict: strongest evidence wins, never invented.
    statuses = [f.password_status for f in report.findings]
    if "DECRYPTED" in statuses:
        report.status, report.certainty = "DECRYPTED", "tinggi"
        report.message = "Password Web Admin terdekripsi dari data backup."
    elif "FOUND" in statuses:
        report.status, report.certainty = "FOUND", "tinggi"
        report.message = "Password Web Admin tersimpan plaintext di backup."
    elif "HASH DETECTED" in statuses:
        report.status, report.certainty = "HASH DETECTED", "sedang"
        report.message = HASH_MSG
    elif "UCI_NULL" in statuses:
        report.status, report.certainty = "UCI_NULL", "tinggi"
        report.message = (
            "Section akun Web Admin ada tetapi UserId/Password bernilai "
            "UCI_NULL (placeholder, bukan password kosong dan bukan bukti "
            "akun tidak ada). " + NOT_FOUND_MSG)
    elif report.findings:
        report.status = "NOT FOUND"
        report.message = NOT_FOUND_MSG
    else:
        report.status = "NOT FOUND"
        report.message = NOT_FOUND_MSG
        report.notes.append(
            "tidak ada section akun Web Admin di seluruh file backup; "
            "akun mungkin tersimpan di partisi/firmware, bukan di backup ini")
    return report


def analyze_text(text: str, *, source_name: str = "") -> ForensicsReport:
    """Analyse already-decoded config text (reader integration path)."""
    return analyze_backup(text.encode("utf-8", "replace"),
                          source_name=source_name)
