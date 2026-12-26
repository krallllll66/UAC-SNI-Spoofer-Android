package com.uacspoofer.desktop.ui

import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.Structure
import com.sun.jna.WString
import com.sun.jna.platform.win32.Ole32
import com.sun.jna.win32.StdCallLibrary
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import java.awt.Window
import java.io.File
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

internal interface FilePicker {
    fun save(fileName: String, filter: FileFilter): File?
    fun open(filter: FileFilter): File?
}

internal data class FileFilter(val patterns: List<String>, val extension: String?) {
    companion object {
        const val ALL = "*.*"
        val PROGRAMS = FileFilter(listOf("*.exe"), "exe")

        fun of(mimeTypes: List<String>): FileFilter {
            val known = mimeTypes.mapNotNull { mime ->
                when (mime) {
                    "text/plain" -> "*.txt"
                    "text/*" -> "*.txt;*.conf;*.json;*.yaml;*.yml;*.csv;*.log"
                    "application/json" -> "*.json"
                    else -> null
                }
            }
            val patterns = if ("application/octet-stream" in mimeTypes) listOf(ALL) + known else known + ALL
            return FileFilter(patterns, known.firstOrNull()?.substringAfter("*.")?.substringBefore(';'))
        }
    }
}

internal object FileDialogs {
    @Volatile
    var picker: FilePicker = WindowsFilePicker

    suspend fun save(fileName: String, mimeType: String): File? =
        withContext(Dispatchers.IO) { picker.save(safeName(fileName), FileFilter.of(listOf(mimeType))) }

    suspend fun open(mimeTypes: List<String>): File? =
        withContext(Dispatchers.IO) { picker.open(FileFilter.of(mimeTypes)) }

    suspend fun openProgram(): File? = withContext(Dispatchers.IO) {
        runCatching { picker.open(FileFilter.PROGRAMS) }
            .onFailure { AppLogRepository.warning(LogSource.APP, "The dialog for picking a program failed", it) }
            .getOrNull()?.takeIf { it.extension.equals("exe", ignoreCase = true) }
    }

    fun safeName(name: String): String =
        name.map { if (it < ' ' || it in "<>:\"/\\|?*") '_' else it }.joinToString("").trim(' ', '.')
}

private object WindowsFilePicker : FilePicker {
    override fun save(fileName: String, filter: FileFilter): File? =
        ask(fileName, filter, OFN_OVERWRITEPROMPT or OFN_PATHMUSTEXIST) { ComDlg32.INSTANCE.GetSaveFileNameW(it) }

    override fun open(filter: FileFilter): File? =
        ask("", filter, OFN_FILEMUSTEXIST or OFN_PATHMUSTEXIST) { ComDlg32.INSTANCE.GetOpenFileNameW(it) }

    private fun ask(fileName: String, filter: FileFilter, flags: Int, show: (OpenFileName) -> Boolean): File? {
        val com = Ole32.INSTANCE.CoInitializeEx(null, Ole32.COINIT_APARTMENTTHREADED)
        try {
            val path = Memory(PATH_CHARS * 2L).apply { clear(); setWideString(0, fileName) }
            val request = OpenFileName().apply {
                lStructSize = size()
                hwndOwner = ownWindow()
                lpstrFilter = filterText(filter.patterns)
                nFilterIndex = 1
                lpstrFile = path
                nMaxFile = PATH_CHARS
                lpstrDefExt = filter.extension?.let(::WString)
                Flags = flags or OFN_EXPLORER or OFN_NOCHANGEDIR or OFN_HIDEREADONLY
            }
            if (show(request)) return File(path.getWideString(0))
            val error = ComDlg32.INSTANCE.CommDlgExtendedError()
            if (error != 0) throw IOException("The file dialog failed (0x${error.toString(16)})")
            return null
        } finally {
            if (com.toInt() >= 0) Ole32.INSTANCE.CoUninitialize()
        }
    }

    private fun ownWindow(): Pointer? =
        Window.getWindows().firstOrNull { it.isShowing && it.isActive }?.let(Native::getWindowPointer)

    private fun filterText(patterns: List<String>): Pointer {
        val text = patterns.joinToString("") { "$it\u0000$it\u0000" } + "\u0000"
        return Memory(text.length * 2L).apply { write(0, text.toCharArray(), 0, text.length) }
    }

    private const val PATH_CHARS = 32_768
    private const val OFN_OVERWRITEPROMPT = 0x2
    private const val OFN_HIDEREADONLY = 0x4
    private const val OFN_NOCHANGEDIR = 0x8
    private const val OFN_PATHMUSTEXIST = 0x800
    private const val OFN_FILEMUSTEXIST = 0x1000
    private const val OFN_EXPLORER = 0x80000
}

@Suppress("FunctionName")
private interface ComDlg32 : StdCallLibrary {
    fun GetSaveFileNameW(request: OpenFileName): Boolean
    fun GetOpenFileNameW(request: OpenFileName): Boolean
    fun CommDlgExtendedError(): Int

    companion object {
        val INSTANCE: ComDlg32 by lazy { Native.load("comdlg32", ComDlg32::class.java) }
    }
}

@Suppress("PropertyName")
@Structure.FieldOrder(
    "lStructSize", "hwndOwner", "hInstance", "lpstrFilter", "lpstrCustomFilter", "nMaxCustFilter", "nFilterIndex",
    "lpstrFile", "nMaxFile", "lpstrFileTitle", "nMaxFileTitle", "lpstrInitialDir", "lpstrTitle", "Flags",
    "nFileOffset", "nFileExtension", "lpstrDefExt", "lCustData", "lpfnHook", "lpTemplateName", "pvReserved",
    "dwReserved", "FlagsEx",
)
internal class OpenFileName : Structure() {
    @JvmField var lStructSize = 0
    @JvmField var hwndOwner: Pointer? = null
    @JvmField var hInstance: Pointer? = null
    @JvmField var lpstrFilter: Pointer? = null
    @JvmField var lpstrCustomFilter: Pointer? = null
    @JvmField var nMaxCustFilter = 0
    @JvmField var nFilterIndex = 0
    @JvmField var lpstrFile: Pointer? = null
    @JvmField var nMaxFile = 0
    @JvmField var lpstrFileTitle: Pointer? = null
    @JvmField var nMaxFileTitle = 0
    @JvmField var lpstrInitialDir: WString? = null
    @JvmField var lpstrTitle: WString? = null
    @JvmField var Flags = 0
    @JvmField var nFileOffset: Short = 0
    @JvmField var nFileExtension: Short = 0
    @JvmField var lpstrDefExt: WString? = null
    @JvmField var lCustData: Pointer? = null
    @JvmField var lpfnHook: Pointer? = null
    @JvmField var lpTemplateName: WString? = null
    @JvmField var pvReserved: Pointer? = null
    @JvmField var dwReserved = 0
    @JvmField var FlagsEx = 0
}
