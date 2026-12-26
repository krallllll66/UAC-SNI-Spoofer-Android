package com.uacspoofer.desktop.runtime

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

internal object SafeFiles {
    private const val TRIES = 40
    private const val PAUSE_MS = 50L

    fun read(file: File): ByteArray = patiently(file) { file.readBytes() }

    fun write(file: File, bytes: ByteArray) {
        file.parentFile?.mkdirs()
        FileOutputStream(file).use {
            it.write(bytes)
            it.fd.sync()
        }
    }

    fun move(from: File, to: File) {
        patiently(from) {
            Files.move(
                from.toPath(), to.toPath(),
                StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE,
            )
        }
    }

    private fun <T> patiently(file: File, action: () -> T): T {
        var attempt = 0
        while (true) {
            try {
                return action()
            } catch (busy: IOException) {
                if (!file.exists() || ++attempt >= TRIES) throw busy
                Thread.sleep(PAUSE_MS)
            }
        }
    }
}
