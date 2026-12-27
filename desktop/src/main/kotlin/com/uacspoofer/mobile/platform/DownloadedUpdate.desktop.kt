package com.uacspoofer.mobile.platform

import com.sun.jna.platform.win32.KnownFolders
import com.sun.jna.platform.win32.Shell32Util
import com.uacspoofer.desktop.runtime.Explorer
import java.io.File

internal const val CAN_SHOW_DOWNLOADED_UPDATE = true

internal fun showDownloadedUpdate(fileName: String) {
    runCatching {
        val folder = File(Shell32Util.getKnownFolderPath(KnownFolders.FOLDERID_Downloads))
        val target = downloadedUpdateTarget(folder, fileName)
        if (target.isDirectory) ProcessBuilder(openFolderCommand(target)).start() else Explorer.show(target)
    }
}

internal fun openFolderCommand(folder: File): List<String> =
    listOf(File(System.getenv("SystemRoot") ?: "C:\\Windows", "explorer.exe").path, "\"${folder.absolutePath}\"")

internal fun downloadedUpdateTarget(folder: File, fileName: String): File {
    val file = File(folder, File(fileName).name)
    return if (fileName.isNotBlank() && file.isFile) file else folder
}
