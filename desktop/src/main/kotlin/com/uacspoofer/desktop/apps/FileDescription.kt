package com.uacspoofer.desktop.apps

import com.sun.jna.Memory
import com.sun.jna.Pointer
import com.sun.jna.platform.win32.Version
import com.sun.jna.ptr.IntByReference
import com.sun.jna.ptr.PointerByReference

internal object FileDescription {
    fun read(path: String): String? {
        val size = Version.INSTANCE.GetFileVersionInfoSize(path, null)
        if (size <= 0) return null
        val info = Memory(size.toLong())
        return if (Version.INSTANCE.GetFileVersionInfo(path, 0, size, info)) find(info) else null
    }

    private fun find(info: Memory): String? {
        return (languages(info) + USUAL).distinct().firstNotNullOfOrNull { language ->
            text(info, "\\StringFileInfo\\$language\\FileDescription")
        }
    }

    private fun languages(info: Memory): List<String> {
        val list = value(info, "\\VarFileInfo\\Translation", unit = 1) ?: return emptyList()
        return (0 until list.size() / 4).map { index ->
            val language = list.getShort(index * 4L).toInt() and 0xffff
            val codePage = list.getShort(index * 4L + 2).toInt() and 0xffff
            "%04x%04x".format(java.util.Locale.ROOT, language, codePage)
        }
    }

    private fun text(info: Memory, name: String): String? {
        val text = value(info, name, unit = Char.SIZE_BYTES) ?: return null
        return String(text.getCharArray(0, (text.size() / Char.SIZE_BYTES).toInt())).substringBefore('\u0000').trim().ifEmpty { null }
    }

    private fun value(info: Memory, name: String, unit: Int): Memory? {
        val start = PointerByReference()
        val length = IntByReference()
        if (!Version.INSTANCE.VerQueryValue(info, name, start, length)) return null
        return start.value?.let { within(info, it, length.value.toLong() * unit) }
    }

    internal fun within(info: Memory, start: Pointer, bytes: Long): Memory? {
        val offset = Pointer.nativeValue(start) - Pointer.nativeValue(info)
        if (offset !in 0 until info.size() || bytes !in 1..info.size() - offset) return null
        return info.share(offset, bytes) as Memory
    }

    private val USUAL = listOf("040904b0", "040904e4", "000004b0")
}
