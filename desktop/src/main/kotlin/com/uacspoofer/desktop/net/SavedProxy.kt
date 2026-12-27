package com.uacspoofer.desktop.net

import com.sun.jna.NativeLibrary
import com.sun.jna.platform.win32.Advapi32
import com.sun.jna.platform.win32.Advapi32Util
import com.sun.jna.platform.win32.Win32Exception
import com.sun.jna.platform.win32.WinError.ERROR_FILE_NOT_FOUND
import com.sun.jna.platform.win32.WinError.ERROR_SUCCESS
import com.sun.jna.platform.win32.WinNT.KEY_READ
import com.sun.jna.platform.win32.WinNT.KEY_WRITE
import com.sun.jna.platform.win32.WinReg.HKEY
import com.sun.jna.platform.win32.WinReg.HKEYByReference
import com.sun.jna.platform.win32.WinReg.HKEY_CURRENT_USER
import com.sun.jna.ptr.IntByReference
import java.nio.ByteBuffer
import java.nio.ByteOrder

internal class SavedProxy(
    private val settings: String = """Software\Microsoft\Windows\CurrentVersion\Internet Settings""",
    private val saved: String = """Software\UacSniSpoofer\SavedProxy""",
    private val runOnce: String = """Software\Microsoft\Windows\CurrentVersion\RunOnce""",
    private val announce: () -> Unit = ::tellPrograms,
) {
    private class Value(val type: Int, val data: ByteArray)

    fun leadsTo(port: Int): Boolean = try {
        number(settings, "ProxyEnable") == 1 && text(settings, "ProxyServer") == "127.0.0.1:$port"
    } catch (_: Win32Exception) {
        false
    }

    fun restore(): Boolean = try {
        if (Advapi32Util.registryKeyExists(HKEY_CURRENT_USER, saved)) {
            val ours = text(saved, "Servers").orEmpty().split(';').filter { it.isNotEmpty() }
            val changed = Advapi32Util.registryGetKeys(HKEY_CURRENT_USER, saved).count { bringBack("$saved\\$it", ours) }
            if (changed > 0) announce()
            write(runOnce, RUN_ONCE_NAME, null)
            removeTree(saved)
        }
        true
    } catch (_: Win32Exception) {
        false
    }

    private fun bringBack(entry: String, ours: List<String>): Boolean {
        if (number(entry, "Complete") != 1) return false
        val block = text(entry, "Unit").orEmpty()
        val key = if (block.isEmpty()) settings else "$settings\\Connections"
        val server = if (block.isEmpty()) text(key, "ProxyServer") else read(key, block)?.let { serverOf(it.data) }
        if (server !in ours) return false
        for (name in if (block.isEmpty()) SINGLE else listOf(block)) write(key, name, read("$entry\\Values", name))
        return true
    }

    private fun serverOf(block: ByteArray): String? {
        if (block.size < 16) return null
        val length = ByteBuffer.wrap(block).order(ByteOrder.LITTLE_ENDIAN).getInt(12)
        return if (length in 0..block.size - 16) String(block, 16, length) else null
    }

    private fun number(key: String, name: String): Int? =
        read(key, name)?.data?.takeIf { it.size == 4 }?.let { ByteBuffer.wrap(it).order(ByteOrder.LITTLE_ENDIAN).int }

    private fun text(key: String, name: String): String? =
        read(key, name)?.let { String(it.data, Charsets.UTF_16LE).substringBefore('\u0000') }

    private fun read(key: String, name: String): Value? = open(key, KEY_READ) { handle ->
        val type = IntByReference()
        val size = IntByReference()
        val found = Advapi32.INSTANCE.RegQueryValueEx(handle, name, 0, type, null as ByteArray?, size)
        if (found == ERROR_FILE_NOT_FOUND) return@open null
        check(found)
        val data = ByteArray(size.value)
        check(Advapi32.INSTANCE.RegQueryValueEx(handle, name, 0, type, data, size))
        Value(type.value, data.copyOf(size.value))
    }

    private fun write(key: String, name: String, value: Value?) {
        open(key, KEY_WRITE) { handle ->
            val code = when (value) {
                null -> Advapi32.INSTANCE.RegDeleteValue(handle, name)
                else -> Advapi32.INSTANCE.RegSetValueEx(handle, name, 0, value.type, value.data, value.data.size)
            }
            if (value != null || code != ERROR_FILE_NOT_FOUND) check(code)
        }
    }

    private fun <T> open(key: String, access: Int, block: (HKEY) -> T): T? {
        val handle = HKEYByReference()
        val code = Advapi32.INSTANCE.RegOpenKeyEx(HKEY_CURRENT_USER, key, 0, access, handle)
        if (code == ERROR_FILE_NOT_FOUND) return null
        check(code)
        try {
            return block(handle.value)
        } finally {
            Advapi32.INSTANCE.RegCloseKey(handle.value)
        }
    }

    private fun removeTree(key: String) {
        Advapi32Util.registryGetKeys(HKEY_CURRENT_USER, key).forEach { removeTree("$key\\$it") }
        Advapi32Util.registryDeleteKey(HKEY_CURRENT_USER, key)
    }

    private fun check(code: Int) {
        if (code != ERROR_SUCCESS) throw Win32Exception(code)
    }

    private companion object {
        const val RUN_ONCE_NAME = "UacSniSpooferProxy"
        val SINGLE = listOf("ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL")

        fun tellPrograms() {
            val setOption = NativeLibrary.getInstance("wininet").getFunction("InternetSetOptionW")
            // INTERNET_OPTION_SETTINGS_CHANGED and INTERNET_OPTION_REFRESH
            for (option in intArrayOf(39, 37)) setOption.invokeInt(arrayOf(null, option, null, 0))
        }
    }
}
