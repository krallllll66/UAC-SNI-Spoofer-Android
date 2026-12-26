package com.uacspoofer.mobile.logging

internal object HomeFolder {
    private const val GAP = """[\\/]+"""
    private const val SHORT_CHAR = """[^\\/\s"<>|:*?~]"""

    private val own: Regex? = pattern(runCatching { System.getProperty("user.home") }.getOrNull())

    fun hidden(text: String): String = hidden(text, own)

    fun hidden(text: String, pattern: Regex?): String = if (pattern == null) text else pattern.replace(text, "~")

    fun pattern(home: String?): Regex? {
        val folder = home.orEmpty().trimEnd('/', '\\')
        val parts = folder.split('/', '\\').filter { it.isNotEmpty() }
        if (parts.size < 2 || folder.count { it == '/' || it == '\\' } < 2) return null
        val drive = parts.first().length == 2 && parts.first()[1] == ':'
        val rooted = folder.first() == '/' || folder.first() == '\\'
        val start = if (rooted) """(?<![\p{L}\p{N}._~-])$GAP""" else """(?<![\p{L}\p{N}])"""
        val above = parts.dropLast(1).joinToString(GAP) { Regex.escape(it) }
        val name = Regex.escape(parts.last())
        val last = if (drive || folder.startsWith("\\\\")) "(?:$name|${shortName(parts.last())})" else name
        val end = """(?![\p{L}\p{N}_-])(?!\.[\p{L}\p{N}])"""
        return Regex(start + above + GAP + last + end, RegexOption.IGNORE_CASE)
    }

    private fun shortName(name: String): String {
        val lead = name.filter { it != ' ' && it != '.' }.take(2)
        val plain = lead.length == 2 && lead.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' }
        val body = if (plain) "${Regex.escape(lead)}$SHORT_CHAR{0,4}" else "$SHORT_CHAR{1,6}"
        return "$body~[0-9]{1,2}"
    }
}
