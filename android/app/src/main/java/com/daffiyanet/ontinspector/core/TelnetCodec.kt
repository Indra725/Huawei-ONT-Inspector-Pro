package com.daffiyanet.ontinspector.core

/** Minimal Telnet IAC handling: strip negotiation, refuse all options. */
object TelnetCodec {
    private const val IAC = 255
    private const val SB = 250
    private const val SE = 240
    private const val WILL = 251
    private const val WONT = 252
    private const val DO = 253
    private const val DONT = 254

    /** Returns (visible bytes, refusal replies to send back). */
    fun feed(data: ByteArray): Pair<ByteArray, ByteArray> {
        val visible = mutableListOf<Byte>()
        val replies = mutableListOf<Byte>()
        var i = 0
        while (i < data.size) {
            val b = data[i].toInt() and 0xFF
            if (b != IAC) {
                visible += data[i]; i++; continue
            }
            if (i + 1 >= data.size) break
            val cmd = data[i + 1].toInt() and 0xFF
            when (cmd) {
                IAC -> { visible += IAC.toByte(); i += 2 }
                WILL, WONT, DO, DONT -> {
                    if (i + 2 >= data.size) { i = data.size; break }
                    val option = data[i + 2]
                    val reply = if (cmd == WILL || cmd == WONT) DONT else WONT
                    replies += IAC.toByte(); replies += reply.toByte(); replies += option
                    i += 3
                }
                SB -> {
                    var j = i + 2
                    while (j + 1 < data.size &&
                        !((data[j].toInt() and 0xFF) == IAC && (data[j + 1].toInt() and 0xFF) == SE)
                    ) j++
                    i = minOf(j + 2, data.size)
                }
                else -> i += 2
            }
        }
        return visible.toByteArray() to replies.toByteArray()
    }

    fun stripIac(data: ByteArray): ByteArray = feed(data).first
}

