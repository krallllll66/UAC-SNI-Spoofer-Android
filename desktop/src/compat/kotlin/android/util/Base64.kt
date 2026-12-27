package android.util

import java.io.ByteArrayOutputStream

object Base64 {
    const val DEFAULT = 0
    const val NO_PADDING = 1
    const val NO_WRAP = 2
    const val URL_SAFE = 8

    @JvmStatic
    fun encodeToString(input: ByteArray, flags: Int): String {
        var encoder = if (flags and URL_SAFE != 0) java.util.Base64.getUrlEncoder() else java.util.Base64.getEncoder()
        if (flags and NO_PADDING != 0) encoder = encoder.withoutPadding()
        val text = encoder.encodeToString(input)
        if (flags and NO_WRAP != 0 || text.isEmpty()) return text
        return text.chunked(76).joinToString("\n", postfix = "\n")
    }

    @JvmStatic
    fun encode(input: ByteArray, flags: Int): ByteArray = encodeToString(input, flags).toByteArray(Charsets.US_ASCII)

    @JvmStatic
    fun decode(text: String, flags: Int): ByteArray = decode(text.toByteArray(Charsets.UTF_8), flags)

    @JvmStatic
    fun decode(input: ByteArray, flags: Int): ByteArray {
        val urlSafe = flags and URL_SAFE != 0
        val out = ByteArrayOutputStream(input.size * 3 / 4)
        var bits = 0
        var digits = 0
        var padding = 0
        for (byte in input) {
            val char = byte.toInt().toChar()
            if (char == '=') {
                padding++
                continue
            }
            val value = when (char) {
                in 'A'..'Z' -> char - 'A'
                in 'a'..'z' -> char - 'a' + 26
                in '0'..'9' -> char - '0' + 52
                if (urlSafe) '-' else '+' -> 62
                if (urlSafe) '_' else '/' -> 63
                else -> continue
            }
            require(padding == 0) { "bad base-64" }
            bits = (bits shl 6) or value
            if (++digits == 4) {
                out.write(bits shr 16)
                out.write(bits shr 8)
                out.write(bits)
                bits = 0
                digits = 0
            }
        }
        // Missing padding is accepted, wrong padding is not.
        val allowed = when (digits) {
            0 -> padding == 0
            2 -> padding == 0 || padding == 2
            3 -> padding == 0 || padding == 1
            else -> false
        }
        require(allowed) { "bad base-64" }
        if (digits == 2) out.write(bits shr 4)
        if (digits == 3) {
            out.write(bits shr 10)
            out.write(bits shr 2)
        }
        return out.toByteArray()
    }
}
