package com.uacspoofer.desktop.runtime

internal object PreferencesXml {
    fun write(values: Map<String, Any>): String = buildString {
        append("<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n")
        for ((name, value) in values) {
            when (value) {
                is String -> append("    <string name=\"").escaped(name).append("\">").escaped(value).append("</string>\n")
                is Set<*> -> {
                    append("    <set name=\"").escaped(name).append("\">\n")
                    value.forEach { append("        <string>").escaped(it as String).append("</string>\n") }
                    append("    </set>\n")
                }
                is Int -> simple("int", name, value)
                is Long -> simple("long", name, value)
                is Float -> simple("float", name, value)
                is Boolean -> simple("boolean", name, value)
                else -> error("Unsupported preference type ${value.javaClass.name}")
            }
        }
        append("</map>\n")
    }

    private fun StringBuilder.simple(type: String, name: String, value: Any) {
        append("    <").append(type).append(" name=\"").escaped(name).append("\" value=\"").append(value).append("\" />\n")
    }

    private fun StringBuilder.escaped(text: String): StringBuilder {
        for (char in text) {
            when {
                char == '&' -> append("&amp;")
                char == '<' -> append("&lt;")
                char == '>' -> append("&gt;")
                char == '"' -> append("&quot;")
                // Half of a pair cannot be written in UTF-8, only as a number.
                char < ' ' && char != '\n' || char == '\uFFFE' || char == '\uFFFF' || char.isSurrogate() ->
                    append("&#").append(char.code).append(';')
                else -> append(char)
            }
        }
        return this
    }

    fun read(text: String): LinkedHashMap<String, Any> = Reader(text).map()

    private class Tag(val name: String, val attributes: Map<String, String>, val closed: Boolean)

    private class Reader(private val text: String) {
        private var at = 0

        fun map(): LinkedHashMap<String, Any> {
            val result = LinkedHashMap<String, Any>()
            val root = tag()
            require(root.name == "map") { "No <map>" }
            if (root.closed) return result
            while (true) {
                val tag = tag()
                if (tag.name == "/map") return result
                val name = requireNotNull(tag.attributes["name"]) { "<${tag.name}> without a name" }
                result[name] = when (tag.name) {
                    "string" -> if (tag.closed) "" else string()
                    "set" -> if (tag.closed) emptySet<String>() else set()
                    "int" -> value(tag).toInt()
                    "long" -> value(tag).toLong()
                    "float" -> value(tag).toFloat()
                    "boolean" -> value(tag).toBooleanStrict()
                    else -> throw IllegalArgumentException("Unknown <${tag.name}>")
                }
            }
        }

        private fun value(tag: Tag): String {
            require(tag.closed) { "<${tag.name}> is not closed" }
            return requireNotNull(tag.attributes["value"]) { "<${tag.name}> without a value" }
        }

        private fun set(): Set<String> {
            val result = LinkedHashSet<String>()
            while (true) {
                val tag = tag()
                if (tag.name == "/set") return result
                require(tag.name == "string") { "<${tag.name}> inside a set" }
                result += if (tag.closed) "" else string()
            }
        }

        private fun string(): String {
            val end = text.indexOf('<', at)
            require(end >= 0) { "Text without an end" }
            val value = plain(text.substring(at, end))
            at = end
            require(tag().name == "/string") { "Text without an end" }
            return value
        }

        private fun tag(): Tag {
            while (true) {
                val start = text.indexOf('<', at)
                require(start >= 0) { "File ends too early" }
                val end = text.indexOf('>', start)
                require(end >= 0) { "File ends too early" }
                require(text.substring(at, start).isBlank()) { "Text outside a value" }
                at = end + 1
                val body = text.substring(start + 1, end)
                if (body.startsWith("?") || body.startsWith("!")) continue
                val closed = body.endsWith("/")
                val inner = if (closed) body.dropLast(1) else body
                val name = inner.substringBefore(' ').trim()
                val attributes = attribute.findAll(inner.substring(name.length))
                    .associate { it.groupValues[1] to plain(it.groupValues[2]) }
                return Tag(name, attributes, closed)
            }
        }

        private fun plain(raw: String): String {
            if ('&' !in raw) return raw
            return entity.replace(raw) { match ->
                val code = match.groupValues[1]
                when {
                    code == "amp" -> "&"
                    code == "lt" -> "<"
                    code == "gt" -> ">"
                    code == "quot" -> "\""
                    code == "apos" -> "'"
                    code.startsWith("#x") -> String(Character.toChars(code.drop(2).toInt(16)))
                    code.startsWith("#") -> String(Character.toChars(code.drop(1).toInt()))
                    else -> throw IllegalArgumentException("Unknown &$code;")
                }
            }
        }
    }

    private val attribute = Regex("""(\w+)\s*=\s*"([^"]*)"""")
    private val entity = Regex("&([^;&]*);")
}
