"""Daftar perangkat di jaringan lokal (LAN) sendiri.

Sumber data hanya dari perangkat ini sendiri: ping sweep subnet lokal
terbatas (/24) lalu tabel ARP sistem operasi (``arp -a`` / ``/proc/net/arp``).
Tidak ada cookie, sesi, atau data pribadi perangkat lain yang diambil;
yang ditampilkan hanya IP, MAC (bila ARP menyediakannya), nama host
(reverse DNS bila bisa), dan status online hasil ping.
"""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

_MAC_RE = re.compile(r"\b([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\b")
_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_ZERO_MAC = "00:00:00:00:00:00"
_BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"


@dataclass
class LanDevice:
    ip: str
    mac: str = ""
    hostname: str = ""
    online: bool = False
    source: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "ip": self.ip,
            "mac": self.mac,
            "hostname": self.hostname,
            "online": self.online,
            "source": self.source,
        }


def _normalise_mac(mac: str) -> str:
    return mac.replace("-", ":").lower()


def parse_arp_a(text: str) -> dict[str, str]:
    """Parse keluaran ``arp -a`` Windows/Linux/macOS menjadi {ip: mac}."""
    result: dict[str, str] = {}
    for line in text.splitlines():
        ip_match = _IP_RE.search(line)
        mac_match = _MAC_RE.search(line)
        if not ip_match or not mac_match:
            continue
        mac = _normalise_mac(mac_match.group(1))
        if mac in (_ZERO_MAC, _BROADCAST_MAC):
            continue
        try:
            ip = str(ipaddress.IPv4Address(ip_match.group(1)))
        except ValueError:
            continue
        result[ip] = mac
    return result


def parse_proc_net_arp(text: str) -> dict[str, str]:
    """Parse /proc/net/arp (Linux/Android) menjadi {ip: mac}."""
    result: dict[str, str] = {}
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        ip, _hw_type, flags, mac = parts[0], parts[1], parts[2], parts[3]
        mac = _normalise_mac(mac)
        if mac in (_ZERO_MAC, _BROADCAST_MAC) or flags == "0x0":
            continue
        try:
            ip = str(ipaddress.IPv4Address(ip))
        except ValueError:
            continue
        result[ip] = mac
    return result


def subnet_hosts(reference_ip: str, prefix: int = 24) -> list[str]:
    """Daftar host dalam subnet referensi, dibatasi /24 (maks 254 host)."""
    prefix = max(24, min(30, prefix))
    network = ipaddress.IPv4Network(f"{reference_ip}/{prefix}", strict=False)
    return [str(host) for host in network.hosts()]


def local_ip(reference_host: str = "") -> str:
    """IP lokal yang dipakai menuju router/host referensi (tanpa kirim data)."""
    target = reference_host.strip() or "192.168.1.1"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(1.0)
            sock.connect((target, 9))
            return str(sock.getsockname()[0])
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return ""


def _ping(ip: str, timeout_ms: int = 400) -> bool:
    system = platform.system().lower()
    if system == "windows":
        command = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    elif system == "darwin":
        command = ["ping", "-c", "1", "-W", str(timeout_ms), ip]
    else:
        command = ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), ip]
    try:
        completed = subprocess.run(
            command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=timeout_ms / 1000 + 2,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return completed.returncode == 0


def _arp_table() -> dict[str, str]:
    try:
        with open("/proc/net/arp", encoding="utf-8") as handle:
            parsed = parse_proc_net_arp(handle.read())
        if parsed:
            return parsed
    except OSError:
        pass
    try:
        completed = subprocess.run(
            ["arp", "-a"], capture_output=True, text=True, timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}
    return parse_arp_a(completed.stdout)


def _hostname(ip: str) -> str:
    try:
        name = socket.gethostbyaddr(ip)[0]
    except (OSError, socket.herror):
        return ""
    return "" if name == ip else name


def scan_lan(reference_host: str = "", *, resolve_names: bool = True) -> list[LanDevice]:
    """Ping sweep subnet lokal lalu gabungkan dengan tabel ARP sendiri."""
    own_ip = local_ip(reference_host)
    reference = reference_host.strip()
    if not _IP_RE.fullmatch(reference):
        reference = own_ip
    if not reference:
        return []
    hosts = subnet_hosts(reference)
    with ThreadPoolExecutor(max_workers=64) as pool:
        online = {ip for ip, ok in zip(hosts, pool.map(_ping, hosts)) if ok}
    arp = _arp_table()
    devices: dict[str, LanDevice] = {}
    for ip in sorted(set(online) | {ip for ip in arp if ip in hosts},
                     key=lambda value: ipaddress.IPv4Address(value)):
        devices[ip] = LanDevice(
            ip=ip,
            mac=arp.get(ip, ""),
            online=ip in online or ip == own_ip,
            source="ping+arp" if ip in online and ip in arp else
                   "ping" if ip in online else "arp",
        )
    if own_ip and own_ip in hosts and own_ip not in devices:
        devices[own_ip] = LanDevice(ip=own_ip, online=True, source="perangkat ini")
    if resolve_names and devices:
        with ThreadPoolExecutor(max_workers=32) as pool:
            names = pool.map(_hostname, list(devices))
        for device, name in zip(devices.values(), names):
            device.hostname = name
    return sorted(devices.values(), key=lambda d: ipaddress.IPv4Address(d.ip))


def render_devices(devices: list[LanDevice], reference_host: str = "") -> str:
    lines = [
        f"Perangkat terhubung di jaringan lokal"
        + (f" (subnet router {reference_host})" if reference_host else ""),
        f"Total: {len(devices)} perangkat",
        "",
        f"{'IP address':<16} {'MAC address':<19} {'Status':<8} Nama host",
        "-" * 72,
    ]
    for device in devices:
        lines.append(
            f"{device.ip:<16} {device.mac or '-':<19} "
            f"{'ONLINE' if device.online else 'ARP':<8} {device.hostname or '-'}"
        )
    if not devices:
        lines.append("(tidak ada perangkat terdeteksi; pastikan terhubung ke WiFi/LAN router)")
    lines += [
        "",
        "Catatan: MAC hanya tampil bila tabel ARP perangkat ini menyediakannya;",
        "beberapa perangkat memakai MAC acak (privasi WiFi). Cookie/sesi",
        "perangkat lain tidak diambil.",
    ]
    return "\n".join(lines)


__all__ = [
    "LanDevice",
    "parse_arp_a",
    "parse_proc_net_arp",
    "subnet_hosts",
    "local_ip",
    "scan_lan",
    "render_devices",
]
