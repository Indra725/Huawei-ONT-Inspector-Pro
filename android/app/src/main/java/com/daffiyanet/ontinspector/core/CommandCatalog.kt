package com.daffiyanet.ontinspector.core

/** Katalog perintah Telnet per merek. Cerminan app/command_catalog.py.
 * Tombol bantu sesudah login manual pengguna sendiri; tidak ada
 * kredensial bawaan/bypass. Template = sintaks beda antar model/firmware,
 * wajib peringatan sebelum kirim. */
data class CommandParam(val name: String, val label: String, val default: String = "")
data class CatalogCommand(
    val brand: String, val group: String, val label: String,
    val templateText: String, val params: List<CommandParam> = emptyList(),
    val danger: Boolean = false, val template: Boolean = false, val note: String = ""
) {
    fun render(values: Map<String, String> = emptyMap()): String {
        var text = templateText
        for (p in params) text = text.replace("{" + p.name + "}", (values[p.name] ?: p.default).trim())
        return text.trim()
    }
}

object CommandCatalog {
    val brands = listOf("Huawei", "ZTE", "FiberHome", "Umum")
    val groups = listOf("Informasi", "Jaringan/WAN", "WiFi", "Upstream/Uplink", "Simpan Permanen")
    val saveCommands = mapOf("Huawei" to "save", "ZTE" to "write", "FiberHome" to "save config", "Umum" to "save")
    val catalog: List<CatalogCommand> = listOf(
        CatalogCommand("Huawei", "Informasi", "Versi perangkat", "display version", listOf(), danger = false, template = false, note = ""),
        CatalogCommand("Huawei", "Informasi", "Hardinfo perangkat", "display equip hardinfo", listOf(), danger = false, template = false, note = ""),
        CatalogCommand("Huawei", "Informasi", "Info WAN", "display wan-info", listOf(), danger = false, template = false, note = ""),
        CatalogCommand("Huawei", "Informasi", "Info WLAN", "display wlan basic-info", listOf(), danger = false, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("Huawei", "Informasi", "Info LAN", "display lan-info", listOf(), danger = false, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("Huawei", "Informasi", "Info optik (redaman)", "display optical-module-info", listOf(), danger = false, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("Huawei", "Jaringan/WAN", "Ping dari modem", "ping {ip}", listOf(CommandParam("ip", "IP tujuan", "8.8.8.8")), danger = false, template = false, note = ""),
        CatalogCommand("Huawei", "Jaringan/WAN", "Ubah IP LAN modem", "set lan ip {lan_ip}", listOf(CommandParam("lan_ip", "IP LAN modem", "192.168.1.1")), danger = true, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("Huawei", "Jaringan/WAN", "Set VLAN WAN", "set wan {wan} vlan {vlan}", listOf(CommandParam("wan", "Nomor WAN", "1"), CommandParam("vlan", "VLAN ID", "0")), danger = true, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("Huawei", "WiFi", "Ganti SSID WiFi", "set wlan basic wlan 1 ssid {ssid}", listOf(CommandParam("ssid", "SSID", "DaffiyaNet")), danger = true, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("Huawei", "WiFi", "Ganti password WiFi", "set wlan security wlan 1 presharedkey {password}", listOf(CommandParam("password", "Password WiFi", "")), danger = true, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("Huawei", "Upstream/Uplink", "Cek mode upstream", "display equip hardinfo", listOf(), danger = false, template = false, note = ""),
        CatalogCommand("Huawei", "Upstream/Uplink", "Cek upstream WAN aktif", "display wan-info", listOf(), danger = false, template = false, note = ""),
        CatalogCommand("Huawei", "Upstream/Uplink", "Ubah upstream ke LAN (template)", "set upport mode {port}", listOf(CommandParam("port", "Port LAN uplink", "1")), danger = true, template = true, note = "Template berisiko: perintah ubah upstream PON ke LAN1 tidak sama di semua model/firmware dan salah perintah bisa memutus akses. Cek output perintah cek upstream dulu, sesuaikan parameter, dan siapkan cara kembali ke PON."),
        CatalogCommand("Huawei", "Simpan Permanen", "Simpan konfigurasi (save)", "save", listOf(), danger = true, template = false, note = ""),
        CatalogCommand("Huawei", "Simpan Permanen", "Reboot perangkat", "reboot", listOf(), danger = true, template = false, note = ""),
        CatalogCommand("ZTE", "Informasi", "Versi perangkat", "show version", listOf(), danger = false, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("ZTE", "Informasi", "Info sistem", "show system", listOf(), danger = false, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("ZTE", "Informasi", "Konfigurasi berjalan", "show running-config", listOf(), danger = false, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("ZTE", "Informasi", "Info WAN", "show wan", listOf(), danger = false, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("ZTE", "Informasi", "Info WLAN", "show wlan", listOf(), danger = false, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("ZTE", "Jaringan/WAN", "Ping dari modem", "ping {ip}", listOf(CommandParam("ip", "IP tujuan", "8.8.8.8")), danger = false, template = false, note = ""),
        CatalogCommand("ZTE", "Jaringan/WAN", "Ubah IP LAN modem", "set lan ip {lan_ip}", listOf(CommandParam("lan_ip", "IP LAN modem", "192.168.1.1")), danger = true, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("ZTE", "Jaringan/WAN", "Set VLAN WAN", "set wan {wan} vlan {vlan}", listOf(CommandParam("wan", "Nomor WAN", "1"), CommandParam("vlan", "VLAN ID", "0")), danger = true, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("ZTE", "WiFi", "Ganti SSID WiFi", "set wlan ssid {ssid}", listOf(CommandParam("ssid", "SSID", "DaffiyaNet")), danger = true, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("ZTE", "WiFi", "Ganti password WiFi", "set wlan password {password}", listOf(CommandParam("password", "Password WiFi", "")), danger = true, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("ZTE", "Upstream/Uplink", "Cek mode upstream", "show wan", listOf(), danger = false, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("ZTE", "Upstream/Uplink", "Ubah upstream ke LAN (template)", "set uplink lan{port}", listOf(CommandParam("port", "Port LAN uplink", "1")), danger = true, template = true, note = "Template berisiko: perintah ubah upstream PON ke LAN1 tidak sama di semua model/firmware dan salah perintah bisa memutus akses. Cek output perintah cek upstream dulu, sesuaikan parameter, dan siapkan cara kembali ke PON."),
        CatalogCommand("ZTE", "Simpan Permanen", "Simpan konfigurasi (write)", "write", listOf(), danger = true, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("ZTE", "Simpan Permanen", "Reboot perangkat", "reboot", listOf(), danger = true, template = false, note = ""),
        CatalogCommand("FiberHome", "Informasi", "Versi perangkat", "show version", listOf(), danger = false, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("FiberHome", "Informasi", "Info perangkat", "show device", listOf(), danger = false, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("FiberHome", "Informasi", "Info WAN", "show wan", listOf(), danger = false, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("FiberHome", "Informasi", "Info WLAN", "show wlan", listOf(), danger = false, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("FiberHome", "Informasi", "Info uplink", "show uplink", listOf(), danger = false, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("FiberHome", "Jaringan/WAN", "Ping dari modem", "ping {ip}", listOf(CommandParam("ip", "IP tujuan", "8.8.8.8")), danger = false, template = false, note = ""),
        CatalogCommand("FiberHome", "Jaringan/WAN", "Ubah IP LAN modem", "set lan ip {lan_ip}", listOf(CommandParam("lan_ip", "IP LAN modem", "192.168.1.1")), danger = true, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("FiberHome", "Jaringan/WAN", "Set VLAN WAN", "set wan {wan} vlan {vlan}", listOf(CommandParam("wan", "Nomor WAN", "1"), CommandParam("vlan", "VLAN ID", "0")), danger = true, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("FiberHome", "WiFi", "Ganti SSID WiFi", "set wlan ssid {ssid}", listOf(CommandParam("ssid", "SSID", "DaffiyaNet")), danger = true, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("FiberHome", "WiFi", "Ganti password WiFi", "set wlan password {password}", listOf(CommandParam("password", "Password WiFi", "")), danger = true, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("FiberHome", "Upstream/Uplink", "Cek mode uplink", "show uplink", listOf(), danger = false, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("FiberHome", "Upstream/Uplink", "Ubah uplink ke LAN (template)", "set uplink lan{port}", listOf(CommandParam("port", "Port LAN uplink", "1")), danger = true, template = true, note = "Template berisiko: perintah ubah upstream PON ke LAN1 tidak sama di semua model/firmware dan salah perintah bisa memutus akses. Cek output perintah cek upstream dulu, sesuaikan parameter, dan siapkan cara kembali ke PON."),
        CatalogCommand("FiberHome", "Simpan Permanen", "Simpan konfigurasi (save config)", "save config", listOf(), danger = true, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("FiberHome", "Simpan Permanen", "Reboot perangkat", "reboot", listOf(), danger = true, template = false, note = ""),
        CatalogCommand("Umum", "Informasi", "Bantuan perintah", "help", listOf(), danger = false, template = false, note = ""),
        CatalogCommand("Umum", "Informasi", "Bantuan (?)", "?", listOf(), danger = false, template = false, note = ""),
        CatalogCommand("Umum", "Jaringan/WAN", "Ping dari modem", "ping {ip}", listOf(CommandParam("ip", "IP tujuan", "8.8.8.8")), danger = false, template = false, note = ""),
        CatalogCommand("Umum", "Simpan Permanen", "Simpan (save)", "save", listOf(), danger = true, template = false, note = ""),
        CatalogCommand("Umum", "Simpan Permanen", "Simpan (write memory)", "write memory", listOf(), danger = true, template = true, note = "Template: sintaks beda antar model/firmware. Cek dulu dengan perintah bantuan (?) di perangkatmu sebelum kirim."),
        CatalogCommand("Umum", "Simpan Permanen", "Keluar sesi", "exit", listOf(), danger = false, template = false, note = ""),
    )

    fun commandsFor(brand: String): List<CatalogCommand> =
        catalog.filter { it.brand == brand || it.brand == "Umum" }
            .sortedBy { groups.indexOf(it.group) }

    fun saveCommand(brand: String): String = saveCommands[brand] ?: "save"
}
