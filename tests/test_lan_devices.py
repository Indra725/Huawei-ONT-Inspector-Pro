"""Parser ARP dan render daftar perangkat LAN (sintetis, tanpa jaringan)."""

from app.lan_devices import (
    LanDevice,
    parse_arp_a,
    parse_proc_net_arp,
    render_devices,
    subnet_hosts,
)

WINDOWS_ARP = """
Interface: 192.168.1.10 --- 0x6
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic
  192.168.1.23          11-22-33-44-55-66     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
"""

LINUX_ARP = """? (192.168.1.1) at aa:bb:cc:dd:ee:ff [ether] on wlan0
phone.lan (192.168.1.23) at 11:22:33:44:55:66 [ether] on wlan0
? (192.168.1.99) at <incomplete> on wlan0
"""

PROC_NET_ARP = """IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        wlan0
192.168.1.23     0x1         0x2         11:22:33:44:55:66     *        wlan0
192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        wlan0
"""


def test_parse_arp_a_windows() -> None:
    parsed = parse_arp_a(WINDOWS_ARP)
    assert parsed == {
        "192.168.1.1": "aa:bb:cc:dd:ee:ff",
        "192.168.1.23": "11:22:33:44:55:66",
    }


def test_parse_arp_a_linux() -> None:
    parsed = parse_arp_a(LINUX_ARP)
    assert parsed["192.168.1.1"] == "aa:bb:cc:dd:ee:ff"
    assert "192.168.1.99" not in parsed


def test_parse_proc_net_arp() -> None:
    parsed = parse_proc_net_arp(PROC_NET_ARP)
    assert parsed == {
        "192.168.1.1": "aa:bb:cc:dd:ee:ff",
        "192.168.1.23": "11:22:33:44:55:66",
    }


def test_subnet_hosts_limited_to_24() -> None:
    hosts = subnet_hosts("192.168.1.1")
    assert len(hosts) == 254
    assert hosts[0] == "192.168.1.1"
    assert len(subnet_hosts("10.0.0.1", prefix=16)) == 254


def test_render_devices_copyable_table() -> None:
    text = render_devices(
        [LanDevice("192.168.1.1", "aa:bb:cc:dd:ee:ff", "router", True, "ping+arp")],
        "192.168.1.1",
    )
    assert "192.168.1.1" in text
    assert "aa:bb:cc:dd:ee:ff" in text
    assert "ONLINE" in text
    assert "router" in text
