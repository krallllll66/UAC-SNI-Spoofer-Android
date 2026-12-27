package com.uacspoofer.mobile.engine.pow

import android.content.Context
import com.uacspoofer.mobile.platform.PlatformFeatures
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject

internal data class PowOpenerEntry(val name: String, val recipe: String)

internal data class PowOpenerFault(val kind: Kind, val line: Int = 0) {
    enum class Kind { EMPTY, TOO_MANY, PREFIX, HEX, TOKEN, EMPTY_PACKET, TOO_LARGE }
}

internal class PowOpenerFaultException(val fault: PowOpenerFault) : IllegalArgumentException(fault.toString())

internal object PowOpener {
    const val MAX_PACKETS = 12
    const val MAX_PACKET_BYTES = 1_400
    const val MAX_NAME = 60
    const val MAX_TEXT = 40_000

    private val NAMED = Regex("\\{([^{}]*)\\}")
    private val LINE = Regex("^\\s*(hex|text|code)\\s*:", RegexOption.IGNORE_CASE)
    private val RANDOM = Regex("r([0-9]{1,4})")
    private val RANGE = Regex("d([0-9]{1,4})-([0-9]{1,4})")
    private val ESCAPE = Regex("\\\\(r|n|0|\\\\|x[0-9a-fA-F]{2})")
    private val HEX_FILL = Regex("[\\s,:-]")

    private val METHODS = setOf(PowCoreConfig.RECIPE_WARP_ANY, PowCoreConfig.RECIPE_WARP_V6, PowCoreConfig.RECIPE_MASQUE_H3_STUN)

    fun appliesTo(linkRecipe: String): Boolean = linkRecipe in METHODS

    fun offered(settings: PowEngineSettings): Boolean = PlatformFeatures.CUSTOM_OPENER &&
        appliesTo(settings.linkRecipe) && settings.exitMode != PowEngineSettings.EXIT_PSIPHON

    fun active(settings: PowEngineSettings): String? =
        settings.customOpener.takeIf { it.isNotEmpty() && offered(settings) }

    fun cleanOrEmpty(recipe: String): String =
        if (recipe.isBlank()) "" else runCatching { check(recipe); clean(recipe) }.getOrDefault("")

    private fun clean(recipe: String): String =
        recipe.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.joinToString("\n")

    fun read(text: String): PowOpenerEntry {
        val lines = text.take(MAX_TEXT).lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()
        val first = lines.indexOfFirst { LINE.containsMatchIn(it) }
        fun plainHex(line: String) = line.length >= 2 && hexBytes(line) != null
        if (first < 0) {
            val samples = lines.filter(::plainHex)
            if (samples.isEmpty() || samples.size < lines.size - 1) return PowOpenerEntry("", lines.joinToString("\n"))
            return PowOpenerEntry(
                name(lines.first().takeUnless(::plainHex).orEmpty()),
                samples.joinToString("\n") { "hex: $it" },
            )
        }
        val body = lines.drop(first)
        val recipe = body.dropLastWhile(::plainHex)
        val samples = body.drop(recipe.size)
        val toolOnly = recipe.any { it.substringBefore(':').trim().equals("code", ignoreCase = true) }
        val kept = if (toolOnly && samples.isNotEmpty()) samples.map { "hex: $it" } else recipe
        return if (first == 1) PowOpenerEntry(name(lines[0]), kept.joinToString("\n"))
        else PowOpenerEntry("", (lines.take(first) + kept).joinToString("\n"))
    }

    fun name(raw: String): String = raw.filterNot { it.isISOControl() }.trim().take(MAX_NAME)

    fun fault(recipe: String): PowOpenerFault? = try {
        check(recipe)
        null
    } catch (error: PowOpenerFaultException) {
        error.fault
    }

    private fun check(recipe: String) {
        var packets = 0
        recipe.lineSequence().forEachIndexed { at, raw ->
            val line = raw.trim()
            if (line.isEmpty()) return@forEachIndexed
            if (packets == MAX_PACKETS) fail(PowOpenerFault.Kind.TOO_MANY)
            checkPacket(line, at + 1)
            packets++
        }
        if (packets == 0) fail(PowOpenerFault.Kind.EMPTY)
    }

    private fun checkPacket(line: String, number: Int) {
        val kind = line.substringBefore(':', "").trim().lowercase()
        if (kind != "hex" && kind != "text") fail(PowOpenerFault.Kind.PREFIX, number)
        val body = line.substringAfter(':').trim()
        var least = 0
        var most = 0
        fun literal(piece: String) {
            val bytes = if (kind == "text") textBytes(piece) else hexBytes(piece) ?: fail(PowOpenerFault.Kind.HEX, number)
            least += bytes.size
            most += bytes.size
        }
        var from = 0
        for (match in NAMED.findAll(body)) {
            literal(body.substring(from, match.range.first))
            val size = size(match.groupValues[1]) ?: fail(PowOpenerFault.Kind.TOKEN, number)
            least += size.first
            most += size.last
            from = match.range.last + 1
        }
        literal(body.substring(from))
        if (least == 0) fail(PowOpenerFault.Kind.EMPTY_PACKET, number)
        if (most > MAX_PACKET_BYTES) fail(PowOpenerFault.Kind.TOO_LARGE, number)
    }

    private fun size(name: String): IntRange? {
        when (name) {
            "ip" -> return 7..39
            "n" -> return 4..4
            "w" -> return 8..8
        }
        RANDOM.matchEntire(name)?.let { match -> return match.groupValues[1].toInt().let { it..it } }
        RANGE.matchEntire(name)?.let { match ->
            val (a, b) = match.destructured.let { (a, b) -> a.toInt() to b.toInt() }
            return minOf(a, b)..maxOf(a, b)
        }
        return null
    }

    private fun hexBytes(text: String): ByteArray? {
        val digits = text.replace("0x", "").replace(HEX_FILL, "")
        if (digits.length % 2 != 0 || digits.any { it !in '0'..'9' && it !in 'a'..'f' && it !in 'A'..'F' }) return null
        return ByteArray(digits.length / 2) { digits.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }

    private fun textBytes(text: String): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        var from = 0
        for (match in ESCAPE.findAll(text)) {
            out.write(text.substring(from, match.range.first).toByteArray())
            out.write(
                when (val code = match.groupValues[1]) {
                    "r" -> 13
                    "n" -> 10
                    "0" -> 0
                    "\\" -> 92
                    else -> code.drop(1).toInt(16)
                },
            )
            from = match.range.last + 1
        }
        out.write(text.substring(from).toByteArray())
        return out.toByteArray()
    }

    private fun fail(kind: PowOpenerFault.Kind, line: Int = 0): Nothing =
        throw PowOpenerFaultException(PowOpenerFault(kind, line))
}

internal class PowOpenerLibrary private constructor(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private val mutable = MutableStateFlow(load())
    val entries: StateFlow<List<PowOpenerEntry>> = mutable.asStateFlow()

    @Synchronized
    fun put(entry: PowOpenerEntry): PowOpenerEntry? {
        val recipe = PowOpener.cleanOrEmpty(entry.recipe)
        if (recipe.isEmpty()) return null
        val clean = PowOpenerEntry(PowOpener.name(entry.name).ifEmpty { "#" + (mutable.value.size + 1) }, recipe)
        val old = mutable.value
        val at = old.indexOfFirst { it.recipe == recipe }
        val list = old.filter { it.recipe != recipe }.toMutableList()
        list.add(if (at < 0) list.size else at.coerceAtMost(list.size), clean)
        store(list.takeLast(MAX_ENTRIES))
        return clean
    }

    @Synchronized
    fun remove(recipe: String) = store(mutable.value.filter { it.recipe != recipe })

    private fun store(list: List<PowOpenerEntry>) {
        val json = JSONArray()
        list.forEach { json.put(JSONObject().put("name", it.name).put("recipe", it.recipe)) }
        prefs.edit().putString(KEY_LIST, json.toString()).apply()
        mutable.value = list
    }

    private fun load(): List<PowOpenerEntry> {
        val json = runCatching { JSONArray(prefs.getString(KEY_LIST, "[]")) }.getOrNull() ?: return emptyList()
        return (0 until json.length()).mapNotNull { index ->
            val item = json.optJSONObject(index) ?: return@mapNotNull null
            val recipe = PowOpener.cleanOrEmpty(item.optString("recipe"))
            if (recipe.isEmpty()) null else PowOpenerEntry(PowOpener.name(item.optString("name")), recipe)
        }.distinctBy { it.recipe }.take(MAX_ENTRIES)
    }

    companion object {
        private const val PREFS = "uac_pow_openers_v1"
        private const val KEY_LIST = "list"
        const val MAX_ENTRIES = 50

        @Volatile private var instance: PowOpenerLibrary? = null

        fun get(context: Context): PowOpenerLibrary = instance ?: synchronized(this) {
            instance ?: PowOpenerLibrary(context.applicationContext).also { instance = it }
        }

        internal fun fresh(context: Context) = PowOpenerLibrary(context.applicationContext)
    }
}
