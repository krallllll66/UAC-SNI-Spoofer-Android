package com.uacspoofer.desktop.net.tunnel

import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.WString
import com.sun.jna.platform.win32.Kernel32
import com.sun.jna.platform.win32.WinBase.INVALID_HANDLE_VALUE
import com.sun.jna.platform.win32.WinNT.HANDLE
import com.sun.jna.ptr.IntByReference
import com.sun.jna.win32.StdCallLibrary
import com.sun.jna.win32.W32APIOptions
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.IOException

internal class PipeServer(name: String) : Closeable {
    @Suppress("FunctionName")
    private interface Api : StdCallLibrary {
        fun CreateNamedPipeW(
            name: WString, openMode: Int, pipeMode: Int, instances: Int, outSize: Int, inSize: Int, timeout: Int, security: Pointer?,
        ): HANDLE

        fun ConnectNamedPipe(pipe: HANDLE, overlapped: Pointer): Boolean
        fun DisconnectNamedPipe(pipe: HANDLE): Boolean
        fun ReadFile(file: HANDLE, buffer: Pointer, size: Int, done: Pointer?, overlapped: Pointer): Boolean
        fun WriteFile(file: HANDLE, buffer: Pointer, size: Int, done: Pointer?, overlapped: Pointer): Boolean
        fun GetOverlappedResult(file: HANDLE, overlapped: Pointer, done: IntByReference, wait: Boolean): Boolean
        fun CancelIoEx(file: HANDLE, overlapped: Pointer): Boolean
        fun GetNamedPipeClientProcessId(pipe: HANDLE, processId: IntByReference): Boolean
    }

    private inner class Operation : Closeable {
        private val overlapped = Memory(OVERLAPPED_SIZE)
        private val event: HANDLE = Kernel32.INSTANCE.CreateEvent(null, true, false, null)
            ?: throw IOException("event: ${Native.getLastError()}")

        fun run(limitMs: Int, begin: (Pointer) -> Boolean): Int {
            overlapped.clear()
            overlapped.setPointer(EVENT_OFFSET, event.pointer)
            Kernel32.INSTANCE.ResetEvent(event)
            if (!begin(overlapped)) {
                when (val code = Native.getLastError()) {
                    ERROR_IO_PENDING -> Unit
                    ERROR_PIPE_CONNECTED -> return 0
                    else -> throw IOException("pipe error $code")
                }
            }
            val waited = Kernel32.INSTANCE.WaitForMultipleObjects(2, arrayOf(event, closing), false, limitMs)
            val done = IntByReference()
            if (waited != 0) {
                API.CancelIoEx(pipe, overlapped)
                if (!API.GetOverlappedResult(pipe, overlapped, done, true)) return -1
                return done.value
            }
            if (!API.GetOverlappedResult(pipe, overlapped, done, true)) throw IOException("pipe error ${Native.getLastError()}")
            return done.value
        }

        override fun close() {
            Kernel32.INSTANCE.CloseHandle(event)
        }
    }

    private val lock = Any()
    private var users = 0
    private var closed = false
    private val closing: HANDLE = Kernel32.INSTANCE.CreateEvent(null, true, false, null)
    private val pipe: HANDLE = API.CreateNamedPipeW(
        WString("""\\.\pipe\$name"""),
        PIPE_ACCESS_DUPLEX or FILE_FLAG_OVERLAPPED or FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_REJECT_REMOTE_CLIENTS, 1, BUFFER, BUFFER, 0, null,
    )
    private val writing = Any()
    private val received = ByteArrayOutputStream()

    init {
        if (pipe == INVALID_HANDLE_VALUE) {
            val code = Native.getLastError()
            Kernel32.INSTANCE.CloseHandle(closing)
            throw IOException("pipe could not be created: $code")
        }
    }

    private fun <T> use(gone: T, block: (Operation) -> T): T {
        synchronized(lock) {
            if (closed) return gone
            users++
        }
        try {
            return Operation().use(block)
        } finally {
            synchronized(lock) {
                users--
                if (closed && users == 0) release()
            }
        }
    }

    fun accept(limitMs: Int): Boolean = use(false) { operation ->
        try {
            operation.run(limitMs) { API.ConnectNamedPipe(pipe, it) } >= 0
        } catch (_: IOException) {
            API.DisconnectNamedPipe(pipe)
            false
        }
    }

    fun reject() {
        use(Unit) { API.DisconnectNamedPipe(pipe) }
    }

    fun clientProcessId(): Long = use(0L) {
        val id = IntByReference()
        if (API.GetNamedPipeClientProcessId(pipe, id)) Integer.toUnsignedLong(id.value) else 0L
    }

    fun readLine(): String? = use(null) { operation ->
        val buffer = Memory(BUFFER.toLong())
        while (true) {
            takeLine()?.let { return@use it }
            if (received.size() > MAX_LINE) throw IOException("line too long")
            val count = try {
                operation.run(INFINITE) { API.ReadFile(pipe, buffer, BUFFER, null, it) }
            } catch (_: IOException) {
                return@use null
            }
            if (count <= 0) return@use null
            received.write(buffer.getByteArray(0, count))
        }
        @Suppress("UNREACHABLE_CODE")
        null
    }

    private fun takeLine(): String? {
        val all = received.toByteArray()
        val end = all.indexOf('\n'.code.toByte())
        if (end < 0) return null
        received.reset()
        received.write(all, end + 1, all.size - end - 1)
        return String(all, 0, end, Charsets.UTF_8).trimEnd('\r')
    }

    fun writeLine(line: String, limitMs: Int = WRITE_MS): Boolean = synchronized(writing) {
        val bytes = "$line\n".toByteArray()
        val memory = Memory(bytes.size.toLong()).apply { write(0, bytes, 0, bytes.size) }
        use(false) { operation ->
            try {
                operation.run(limitMs) { API.WriteFile(pipe, memory, bytes.size, null, it) } == bytes.size
            } catch (_: IOException) {
                false
            }
        }
    }

    override fun close(): Unit = synchronized(lock) {
        if (closed) return
        closed = true
        Kernel32.INSTANCE.SetEvent(closing)
        if (users == 0) release()
    }

    private fun release() {
        Kernel32.INSTANCE.CloseHandle(pipe)
        Kernel32.INSTANCE.CloseHandle(closing)
    }

    private companion object {
        val API: Api by lazy { Native.load("kernel32", Api::class.java, W32APIOptions.DEFAULT_OPTIONS) }

        const val OVERLAPPED_SIZE = 32L
        const val EVENT_OFFSET = 24L
        const val PIPE_ACCESS_DUPLEX = 3
        const val FILE_FLAG_OVERLAPPED = 0x40000000
        const val FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
        const val PIPE_REJECT_REMOTE_CLIENTS = 8
        const val ERROR_PIPE_CONNECTED = 535
        const val ERROR_IO_PENDING = 997
        const val INFINITE = -1
        const val BUFFER = 64 * 1024
        const val MAX_LINE = 1024 * 1024
        const val WRITE_MS = 3_000
    }
}
