package android.os

import android.system.Os
import java.io.Closeable
import java.io.FileDescriptor
import java.io.IOException
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class ParcelFileDescriptor private constructor(
    private val number: Int,
    private val owned: AutoCloseable?,
    private val descriptor: FileDescriptor,
) : Closeable {
    private val closed = AtomicBoolean(false)

    val fd: Int
        get() {
            check(!closed.get()) { "Already closed" }
            return number
        }

    val fileDescriptor: FileDescriptor get() = descriptor

    fun detachFd(): Int {
        val result = fd
        closed.set(true)
        return result
    }

    override fun close() {
        if (closed.compareAndSet(false, true)) owned?.close()
    }

    companion object {
        private val numbers = AtomicInteger(0x4000_0000)

        @JvmStatic
        fun owning(owned: AutoCloseable?): ParcelFileDescriptor =
            ParcelFileDescriptor(numbers.incrementAndGet(), owned, FileDescriptor())

        @JvmStatic
        fun fromSocket(socket: Socket): ParcelFileDescriptor {
            val descriptor = FileDescriptor()
            Os.remember(descriptor, socket)
            return ParcelFileDescriptor(numbers.incrementAndGet(), null, descriptor)
        }

        @JvmStatic
        fun dup(original: FileDescriptor): ParcelFileDescriptor =
            throw IOException("Descriptors cannot be duplicated on Windows")
    }
}
