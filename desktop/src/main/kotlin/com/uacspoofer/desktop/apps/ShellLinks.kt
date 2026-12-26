package com.uacspoofer.desktop.apps

import com.sun.jna.Function
import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.WString
import com.sun.jna.platform.win32.Guid
import com.sun.jna.platform.win32.Ole32
import com.sun.jna.platform.win32.WTypes
import com.sun.jna.ptr.PointerByReference
import java.io.File

internal data class ShellLink(val file: File, val target: String, val arguments: String)

internal object ShellLinks {
    fun read(files: List<File>): List<ShellLink> {
        if (files.isEmpty()) return emptyList()
        val text = Memory(TEXT_CHARS * 2L)
        return withCom { files.mapNotNull { file -> runCatching { read(file, text) }.getOrNull() } }
    }

    private fun read(file: File, text: Memory): ShellLink? = withLink { link, storage ->
        if (storage.call(LOAD, WString(file.path), STGM_READ) != 0) return@withLink null
        text.clear()
        if (link.call(GET_PATH, text, TEXT_CHARS, null, 0) != 0) return@withLink null
        val target = text.getWideString(0)
        text.clear()
        val arguments = if (link.call(GET_ARGUMENTS, text, TEXT_CHARS) == 0) text.getWideString(0) else ""
        if (target.isEmpty()) null else ShellLink(file, target, arguments)
    }

    internal fun <T> withCom(work: () -> T): T {
        val initialised = Ole32.INSTANCE.CoInitializeEx(null, Ole32.COINIT_APARTMENTTHREADED).toInt() >= 0
        try {
            return work()
        } finally {
            if (initialised) Ole32.INSTANCE.CoUninitialize()
        }
    }

    internal fun <T> withLink(work: (link: Com, storage: Com) -> T): T? {
        val made = PointerByReference()
        val created = Ole32.INSTANCE.CoCreateInstance(
            Guid.CLSID(SHELL_LINK_CLASS), null, WTypes.CLSCTX_INPROC_SERVER, Guid.IID(SHELL_LINK), made,
        )
        if (created.toInt() != 0) return null
        return Com(made.value).use { link -> link.query(PERSIST_FILE)?.use { work(link, it) } }
    }

    internal class Com(private val self: Pointer) : AutoCloseable {
        fun call(position: Int, vararg arguments: Any?): Int {
            val table = self.getPointer(0)
            val function = Function.getFunction(table.getPointer(position.toLong() * Native.POINTER_SIZE))
            return function.invokeInt(arrayOf(self, *arguments))
        }

        fun query(interfaceId: String): Com? {
            val result = PointerByReference()
            val id = Guid.GUID(interfaceId).also { it.write() }
            return if (call(QUERY_INTERFACE, id.pointer, result) == 0) Com(result.value) else null
        }

        override fun close() {
            call(RELEASE)
        }
    }

    private const val SHELL_LINK_CLASS = "{00021401-0000-0000-C000-000000000046}"
    private const val SHELL_LINK = "{000214F9-0000-0000-C000-000000000046}"
    private const val PERSIST_FILE = "{0000010B-0000-0000-C000-000000000046}"

    private const val QUERY_INTERFACE = 0
    private const val RELEASE = 2
    private const val GET_PATH = 3
    private const val GET_ARGUMENTS = 10
    private const val LOAD = 5

    private const val STGM_READ = 0
    private const val TEXT_CHARS = 32_768
}
