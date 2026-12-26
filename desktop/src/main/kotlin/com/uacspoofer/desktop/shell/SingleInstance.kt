package com.uacspoofer.desktop.shell

import com.sun.jna.platform.win32.Kernel32
import com.sun.jna.platform.win32.WinBase
import com.sun.jna.platform.win32.WinNT.HANDLE
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.CompletableFuture
import kotlin.concurrent.thread

internal class SingleInstance private constructor(private val stop: HANDLE, private val owner: Thread) : AutoCloseable {
    private var closed = false

    @Synchronized
    override fun close() {
        if (closed) return
        closed = true
        kernel.SetEvent(stop)
        owner.join(2_000)
    }

    companion object {
        private const val WAIT_MS = 25_000
        private val kernel = Kernel32.INSTANCE

        fun acquire(dataDir: File, waitMs: Int = WAIT_MS, onShow: () -> Boolean): SingleInstance? {
            val result = CompletableFuture<SingleInstance?>()
            thread(name = "single-instance", isDaemon = true) {
                try {
                    own(nameFor(dataDir), waitMs, onShow, result)
                } catch (error: Throwable) {
                    if (!result.completeExceptionally(error)) throw error
                }
            }
            return result.get()
        }

        private fun own(name: String, waitMs: Int, onShow: () -> Boolean, result: CompletableFuture<SingleInstance?>) {
            val mutex = opened(kernel.CreateMutex(null, false, "$name-owner"))
            val show = opened(kernel.CreateEvent(null, false, false, "$name-show"))
            val shown = opened(kernel.CreateEvent(null, false, false, "$name-shown"))
            val stop = opened(kernel.CreateEvent(null, true, false, null))
            val all = listOf(mutex, show, shown, stop)
            if (!isObject(0, kernel.WaitForSingleObject(mutex, 0))) {
                Win32.user.AllowSetForegroundWindow(Win32.ASFW_ANY)
                kernel.ResetEvent(shown)
                kernel.SetEvent(show)
                if (!isObject(1, kernel.WaitForMultipleObjects(2, arrayOf(shown, mutex), false, waitMs))) {
                    all.forEach(kernel::CloseHandle)
                    result.complete(null)
                    return
                }
                // The old owner may have left our own question unanswered.
                kernel.ResetEvent(show)
            }
            result.complete(SingleInstance(stop, Thread.currentThread()))
            while (kernel.WaitForMultipleObjects(2, arrayOf(stop, show), false, WinBase.INFINITE) == 1) {
                if (onShow()) kernel.SetEvent(shown)
            }
            kernel.ReleaseMutex(mutex)
            all.forEach(kernel::CloseHandle)
        }

        private fun isObject(index: Int, answer: Int) =
            answer == WinBase.WAIT_OBJECT_0 + index || answer == WinBase.WAIT_ABANDONED + index

        private fun opened(handle: HANDLE?): HANDLE = handle ?: error("Windows error ${kernel.GetLastError()}")

        internal fun nameFor(dataDir: File): String {
            val path = runCatching { dataDir.canonicalPath }.getOrElse { dataDir.absolutePath }.lowercase()
            val hash = MessageDigest.getInstance("SHA-256").digest(path.toByteArray())
            return "Global\\UacSniSpoofer-" + hash.take(12).joinToString("") { "%02x".format(it) }
        }
    }
}
