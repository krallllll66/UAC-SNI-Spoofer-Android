package com.uacspoofer.mobile.profiles

import java.io.ByteArrayOutputStream
import java.net.URI

internal class ProfileLink private constructor(val uri: URI, val rawName: String) {
    val name: String get() = decodeName(rawName)

    companion object {
        private const val PLAIN = "-_.~:/?[]@!$&'()*+,;="

        fun parse(text: String): ProfileLink =
            ProfileLink(URI(escape(text.substringBefore('#'))), text.substringAfter('#', ""))

        fun decodeName(raw: String): String {
            val bytes = ByteArrayOutputStream(raw.length)
            var index = 0
            while (index < raw.length) {
                val code = raw.codePointAt(index)
                when {
                    isEscape(raw, index) -> {
                        bytes.write(raw.substring(index + 1, index + 3).toInt(16))
                        index += 3
                        continue
                    }
                    code == '+'.code -> bytes.write(' '.code)
                    else -> bytes.write(String(Character.toChars(code)).toByteArray(Charsets.UTF_8))
                }
                index += Character.charCount(code)
            }
            return bytes.toString(Charsets.UTF_8.name()).map { if (it.isISOControl()) ' ' else it }.joinToString("").trim()
        }

        fun shorten(name: String, limit: Int): String = when {
            name.length <= limit -> name
            name[limit - 1].isHighSurrogate() -> name.take(limit - 1)
            else -> name.take(limit)
        }

        private fun escape(text: String): String {
            val out = StringBuilder(text.length + 16)
            var index = 0
            while (index < text.length) {
                val code = text.codePointAt(index)
                val plain = code < 128 && (code.toChar().isLetterOrDigit() || code.toChar() in PLAIN)
                if (plain || isEscape(text, index)) {
                    out.append(code.toChar())
                } else {
                    String(Character.toChars(code)).toByteArray(Charsets.UTF_8).forEach { byte ->
                        out.append('%').append(HEX[(byte.toInt() and 0xff) ushr 4]).append(HEX[byte.toInt() and 0x0f])
                    }
                }
                index += Character.charCount(code)
            }
            return out.toString()
        }

        private const val HEX = "0123456789ABCDEF"

        private fun isEscape(text: String, index: Int): Boolean =
            text[index] == '%' && index + 2 < text.length && isHex(text[index + 1]) && isHex(text[index + 2])

        private fun isHex(char: Char) = char in '0'..'9' || char in 'a'..'f' || char in 'A'..'F'
    }
}
