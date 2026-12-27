package com.uacspoofer.desktop.ui

import androidx.compose.ui.text.font.FontFamily
import java.nio.ByteBuffer
import org.jetbrains.skia.Data
import org.jetbrains.skia.FontMgr
import org.jetbrains.skia.FontVariation
import org.jetbrains.skia.paragraph.TypefaceFontProvider

internal object PhoneFont {
    private const val NAME = "UAC Roboto"

    private const val SKIA_DEFAULT = "sans-serif"
    private val weights = 100..900 step 100

    private val typefaces by lazy {
        val bytes = PhoneFont::class.java.getResourceAsStream("/font/roboto.ttf")!!.use { it.readBytes() }
        usePhoneLineHeight(bytes)
        val variable = checkNotNull(FontMgr.default.makeFromData(Data.makeFromBytes(bytes)))
        weights.map { variable.makeClone(arrayOf(FontVariation("wght", it.toFloat())), 0) }
    }

    private val prepared = java.util.Collections.newSetFromMap(java.util.WeakHashMap<Any, Boolean>())

    @Synchronized
    fun install(resolver: FontFamily.Resolver) {
        if (!prepared.add(resolver)) return
        addToFamilies()
        val loader = privateField(resolver, "platformFontLoader")
        val cache = privateField(loader, "fontCache")
        val provider = privateField(cache, "fontProvider") as TypefaceFontProvider
        for (name in listOf(NAME, SKIA_DEFAULT)) typefaces.forEach { provider.registerTypeface(it, name) }
    }

    private fun usePhoneLineHeight(bytes: ByteArray) {
        val font = ByteBuffer.wrap(bytes)
        fun table(name: String): Int {
            val entry = (0 until font.getShort(4)).map { 12 + 16 * it }
                .first { String(bytes, it, 4, Charsets.US_ASCII) == name }
            return font.getInt(entry + 8)
        }
        val hhea = table("hhea")
        val os2 = table("OS/2")
        font.putShort(os2 + 74, font.getShort(hhea + 4))
        font.putShort(os2 + 76, (-font.getShort(hhea + 6)).toShort())
    }

    private fun addToFamilies() {
        val file = Class.forName("androidx.compose.ui.text.platform.PlatformFont_skikoKt")
        val getter = file.getDeclaredMethod("getGenericFontFamiliesMapping").apply { isAccessible = true }
        @Suppress("UNCHECKED_CAST")
        val families = getter.invoke(null) as MutableMap<String, List<String>>
        val name = FontFamily.SansSerif.name
        val current = families.getValue(name)
        if (NAME !in current) families[name] = listOf(NAME) + current
    }

    private fun privateField(owner: Any, name: String): Any =
        owner.javaClass.getDeclaredField(name).apply { isAccessible = true }.get(owner)
}
