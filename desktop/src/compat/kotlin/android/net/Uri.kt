package android.net

import java.io.File
import java.net.URLDecoder
import java.net.URLEncoder

class Uri private constructor(private val text: String) {
    val scheme: String? = Regex("^([A-Za-z][A-Za-z0-9+.-]*):").find(text)?.groupValues?.get(1)

    private val rest = if (scheme == null) text else text.substring(scheme.length + 1)

    val host: String?
        get() {
            if (!rest.startsWith("//")) return null
            val authority = rest.drop(2).takeWhile { it !in "/?#" }.substringAfterLast('@')
            if (authority.startsWith("[")) return authority.substringBefore(']') + "]"
            return authority.substringBefore(':').ifEmpty { null }
        }

    val path: String?
        get() {
            val raw = when {
                rest.startsWith("//") -> rest.drop(2).dropWhile { it !in "/?#" }
                rest.startsWith("/") || scheme == null -> rest
                else -> return null
            }
            return decode(raw.takeWhile { it !in "?#" })
        }

    val lastPathSegment: String? get() = path?.split('/')?.lastOrNull { it.isNotEmpty() }

    override fun toString(): String = text
    override fun equals(other: Any?): Boolean = other is Uri && other.text == text
    override fun hashCode(): Int = text.hashCode()

    companion object {
        @JvmField val EMPTY = Uri("")

        fun parse(text: String): Uri = Uri(text)

        fun fromFile(file: File): Uri {
            val path = file.absolutePath.replace('\\', '/').split('/').joinToString("/") { encode(it).replace("%3A", ":") }
            // \\server\share already starts with slashes, C:\ needs one.
            return Uri("file://" + if (path.startsWith("/")) path else "/$path")
        }

        fun encode(text: String): String = URLEncoder.encode(text, "UTF-8").replace("+", "%20")

        fun decode(text: String): String = URLDecoder.decode(text.replace("+", "%2B"), "UTF-8")
    }
}
