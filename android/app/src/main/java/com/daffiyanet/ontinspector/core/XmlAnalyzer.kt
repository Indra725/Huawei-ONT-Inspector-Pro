package com.daffiyanet.ontinspector.core

/**
 * Read-only analysis of an ONT XML configuration (e.g. hw_ctree.xml).
 * Credential-bearing attribute values are always withheld.
 * DOCTYPE is rejected outright to avoid entity-expansion attacks.
 */
object XmlAnalyzer {

    private val SENSITIVE = listOf(
        "password", "passwd", "psk", "presharedkey", "secret",
        "salt", "key", "credential", "token", "auth"
    )

    private val TAG = Regex("""<([A-Za-z_][\w:.-]*)((?:\s+[\w:.-]+\s*=\s*"[^"]*")*)\s*/?>""")
    private val ATTR = Regex("""([\w:.-]+)\s*=\s*"([^"]*)"""")

    data class Entry(val tag: String, val attributes: Map<String, String>)
    data class Report(
        val elementCount: Int,
        val withheldCount: Int,
        val entries: List<Entry>,
        val error: String? = null
    )

    fun isSensitive(attribute: String): Boolean {
        val lowered = attribute.lowercase()
        return SENSITIVE.any { lowered.contains(it) }
    }

    fun analyze(xml: String, maxEntries: Int = 200): Report {
        if (xml.contains("<!DOCTYPE", ignoreCase = true)) {
            return Report(0, 0, emptyList(), "DOCTYPE ditolak (keamanan XML)")
        }
        var withheld = 0
        val entries = mutableListOf<Entry>()
        val matches = TAG.findAll(xml)
        var count = 0
        for (match in matches) {
            count++
            if (entries.size >= maxEntries) continue
            val attrs = linkedMapOf<String, String>()
            for (attr in ATTR.findAll(match.groupValues[2])) {
                val name = attr.groupValues[1]
                val value = attr.groupValues[2]
                if (value.isNotEmpty() && isSensitive(name)) {
                    attrs[name] = "***REDACTED***"
                    withheld++
                } else {
                    attrs[name] = value
                }
            }
            if (attrs.isNotEmpty()) entries += Entry(match.groupValues[1], attrs)
        }
        if (count == 0) {
            return Report(0, 0, emptyList(), "Tidak ada elemen XML terbaca")
        }
        return Report(count, withheld, entries)
    }
}
