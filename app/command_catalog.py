"""Katalog perintah Telnet per merek untuk Universal ONT Inspector Pro.

Katalog ini hanya daftar tombol bantu sesudah pengguna login Telnet dengan
kredensialnya sendiri. Tidak ada kredensial bawaan dan tidak ada bypass:
perintah dikirim persis ke sesi yang sudah terautentikasi, sama seperti
pengguna mengetiknya sendiri di terminal.

Perintah baca yang umum terdokumentasi ditandai ``template=False``.
Perintah mengubah pengaturan yang sintaksnya berbeda antar model/firmware
ditandai ``template=True`` dan wajib ditampilkan dengan peringatan: nilai
parameter dan sintaks harus dicek pengguna terhadap perangkatnya sebelum
dikirim. Aplikasi tidak mengarang perintah pasti untuk ubah upstream.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CommandParam:
    name: str
    label: str
    default: str = ""


@dataclass(frozen=True)
class CatalogCommand:
    brand: str          # Huawei / ZTE / FiberHome / Umum
    group: str          # Informasi / Jaringan-WAN / WiFi / Upstream-Uplink / Simpan Permanen
    label: str
    template_text: str  # boleh memuat {param}
    params: tuple[CommandParam, ...] = ()
    danger: bool = False    # mengubah/menyimpan/reboot -> konfirmasi
    template: bool = False  # sintaks belum pasti -> peringatan
    note: str = ""

    def render(self, values: dict[str, str] | None = None) -> str:
        values = values or {}
        text = self.template_text
        for param in self.params:
            value = str(values.get(param.name, param.default)).strip()
            text = text.replace("{" + param.name + "}", value)
        return text.strip()


BRANDS = ("Huawei", "ZTE", "FiberHome", "Umum")
GROUPS = ("Informasi", "Jaringan/WAN", "WiFi", "Upstream/Uplink", "Simpan Permanen")

_WARN = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."
_UPSTREAM_WARN = (
    "Template berisiko: perintah ubah upstream PON ke LAN1 tidak sama di semua "
    "model/firmware dan salah perintah bisa memutus akses. Cek output perintah "
    "cek upstream dulu, sesuaikan parameter, dan siapkan cara kembali ke PON."
)


def _c(brand, group, label, text, params=(), danger=False, template=False, note=""):
    return CatalogCommand(brand, group, label, text, tuple(params), danger, template, note)


_SSID = CommandParam("ssid", "SSID", "DaffiyaNet")
_WIFI_PW = CommandParam("password", "Password WiFi", "")
_VLAN = CommandParam("vlan", "VLAN ID", "0")
_IP = CommandParam("ip", "IP tujuan", "8.8.8.8")
_LAN_IP = CommandParam("lan_ip", "IP LAN modem", "192.168.1.1")
_WAN_IDX = CommandParam("wan", "Nomor WAN", "1")
_PORT = CommandParam("port", "Port LAN uplink", "1")

CATALOG: tuple[CatalogCommand, ...] = (
    # ---------------------------------------------------------------- Huawei
    _c("Huawei", "Informasi", "Versi perangkat", "display version"),
    _c("Huawei", "Informasi", "Hardinfo perangkat", "display equip hardinfo"),
    _c("Huawei", "Informasi", "Info WAN", "display wan-info"),
    _c("Huawei", "Informasi", "Info WLAN", "display wlan basic-info", template=True, note=_WARN),
    _c("Huawei", "Informasi", "Info LAN", "display lan-info", template=True, note=_WARN),
    _c("Huawei", "Informasi", "Info optik (redaman)", "display optical-module-info", template=True, note=_WARN),
    _c("Huawei", "Jaringan/WAN", "Ping dari modem", "ping {ip}", (_IP,)),
    _c("Huawei", "Jaringan/WAN", "Ubah IP LAN modem", "set lan ip {lan_ip}", (_LAN_IP,),
       danger=True, template=True, note=_WARN),
    _c("Huawei", "Jaringan/WAN", "Set VLAN WAN", "set wan {wan} vlan {vlan}", (_WAN_IDX, _VLAN),
       danger=True, template=True, note=_WARN),
    _c("Huawei", "WiFi", "Ganti SSID WiFi", "set wlan basic wlan 1 ssid {ssid}", (_SSID,),
       danger=True, template=True, note=_WARN),
    _c("Huawei", "WiFi", "Ganti password WiFi", "set wlan security wlan 1 presharedkey {password}",
       (_WIFI_PW,), danger=True, template=True, note=_WARN),
    _c("Huawei", "Upstream/Uplink", "Cek mode upstream", "display equip hardinfo"),
    _c("Huawei", "Upstream/Uplink", "Cek upstream WAN aktif", "display wan-info"),
    _c("Huawei", "Upstream/Uplink", "Ubah upstream ke LAN (template)",
       "set upport mode {port}", (_PORT,), danger=True, template=True, note=_UPSTREAM_WARN),
    _c("Huawei", "Simpan Permanen", "Simpan konfigurasi (save)", "save", danger=True),
    _c("Huawei", "Simpan Permanen", "Reboot perangkat", "reboot", danger=True),

    # ------------------------------------------------------------------- ZTE
    _c("ZTE", "Informasi", "Versi perangkat", "show version", template=True, note=_WARN),
    _c("ZTE", "Informasi", "Info sistem", "show system", template=True, note=_WARN),
    _c("ZTE", "Informasi", "Konfigurasi berjalan", "show running-config", template=True, note=_WARN),
    _c("ZTE", "Informasi", "Info WAN", "show wan", template=True, note=_WARN),
    _c("ZTE", "Informasi", "Info WLAN", "show wlan", template=True, note=_WARN),
    _c("ZTE", "Jaringan/WAN", "Ping dari modem", "ping {ip}", (_IP,)),
    _c("ZTE", "Jaringan/WAN", "Ubah IP LAN modem", "set lan ip {lan_ip}", (_LAN_IP,),
       danger=True, template=True, note=_WARN),
    _c("ZTE", "Jaringan/WAN", "Set VLAN WAN", "set wan {wan} vlan {vlan}", (_WAN_IDX, _VLAN),
       danger=True, template=True, note=_WARN),
    _c("ZTE", "WiFi", "Ganti SSID WiFi", "set wlan ssid {ssid}", (_SSID,),
       danger=True, template=True, note=_WARN),
    _c("ZTE", "WiFi", "Ganti password WiFi", "set wlan password {password}", (_WIFI_PW,),
       danger=True, template=True, note=_WARN),
    _c("ZTE", "Upstream/Uplink", "Cek mode upstream", "show wan", template=True, note=_WARN),
    _c("ZTE", "Upstream/Uplink", "Ubah upstream ke LAN (template)",
       "set uplink lan{port}", (_PORT,), danger=True, template=True, note=_UPSTREAM_WARN),
    _c("ZTE", "Simpan Permanen", "Simpan konfigurasi (write)", "write", danger=True,
       template=True, note=_WARN),
    _c("ZTE", "Simpan Permanen", "Reboot perangkat", "reboot", danger=True),

    # -------------------------------------------------------------- FiberHome
    _c("FiberHome", "Informasi", "Versi perangkat", "show version", template=True, note=_WARN),
    _c("FiberHome", "Informasi", "Info perangkat", "show device", template=True, note=_WARN),
    _c("FiberHome", "Informasi", "Info WAN", "show wan", template=True, note=_WARN),
    _c("FiberHome", "Informasi", "Info WLAN", "show wlan", template=True, note=_WARN),
    _c("FiberHome", "Informasi", "Info uplink", "show uplink", template=True, note=_WARN),
    _c("FiberHome", "Jaringan/WAN", "Ping dari modem", "ping {ip}", (_IP,)),
    _c("FiberHome", "Jaringan/WAN", "Ubah IP LAN modem", "set lan ip {lan_ip}", (_LAN_IP,),
       danger=True, template=True, note=_WARN),
    _c("FiberHome", "Jaringan/WAN", "Set VLAN WAN", "set wan {wan} vlan {vlan}", (_WAN_IDX, _VLAN),
       danger=True, template=True, note=_WARN),
    _c("FiberHome", "WiFi", "Ganti SSID WiFi", "set wlan ssid {ssid}", (_SSID,),
       danger=True, template=True, note=_WARN),
    _c("FiberHome", "WiFi", "Ganti password WiFi", "set wlan password {password}", (_WIFI_PW,),
       danger=True, template=True, note=_WARN),
    _c("FiberHome", "Upstream/Uplink", "Cek mode uplink", "show uplink", template=True, note=_WARN),
    _c("FiberHome", "Upstream/Uplink", "Ubah uplink ke LAN (template)",
       "set uplink lan{port}", (_PORT,), danger=True, template=True, note=_UPSTREAM_WARN),
    _c("FiberHome", "Simpan Permanen", "Simpan konfigurasi (save config)", "save config",
       danger=True, template=True, note=_WARN),
    _c("FiberHome", "Simpan Permanen", "Reboot perangkat", "reboot", danger=True),

    # ------------------------------------------------------------------ Umum
    _c("Umum", "Informasi", "Bantuan perintah", "help"),
    _c("Umum", "Informasi", "Bantuan (?)", "?"),
    _c("Umum", "Jaringan/WAN", "Ping dari modem", "ping {ip}", (_IP,)),
    _c("Umum", "Simpan Permanen", "Simpan (save)", "save", danger=True),
    _c("Umum", "Simpan Permanen", "Simpan (write memory)", "write memory", danger=True,
       template=True, note=_WARN),
    _c("Umum", "Simpan Permanen", "Keluar sesi", "exit"),
)

# Perintah simpan permanen per merek untuk tombol khusus SIMPAN PERMANEN.
SAVE_COMMANDS = {
    "Huawei": "save",
    "ZTE": "write",
    "FiberHome": "save config",
    "Umum": "save",
}


def commands_for(brand: str) -> list[CatalogCommand]:
    """Perintah merek terpilih + perintah Umum, urut per kelompok."""
    selected = [c for c in CATALOG if c.brand in (brand, "Umum")]
    order = {group: index for index, group in enumerate(GROUPS)}
    return sorted(selected, key=lambda c: order.get(c.group, 99))


def save_command(brand: str) -> str:
    return SAVE_COMMANDS.get(brand, "save")


__all__ = [
    "BRANDS", "GROUPS", "CATALOG", "SAVE_COMMANDS",
    "CatalogCommand", "CommandParam", "commands_for", "save_command",
]
