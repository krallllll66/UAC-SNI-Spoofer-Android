package android.system

import com.sun.jna.Memory
import com.sun.jna.platform.win32.Kernel32
import com.sun.jna.platform.win32.WinBase
import com.sun.jna.platform.win32.WinError
import com.sun.jna.platform.win32.WinNT
import java.io.File
import java.io.FileDescriptor
import java.net.Socket
import java.util.Collections
import java.util.WeakHashMap
import jdk.net.ExtendedSocketOptions

object OsConstants {
    @JvmField val AF_UNIX = 1
    @JvmField val AF_INET = 2
    @JvmField val AF_INET6 = 10
    @JvmField val SOCK_SEQPACKET = 5
    @JvmField val IPPROTO_IP = 0
    @JvmField val IPPROTO_TCP = 6
    @JvmField val IP_TTL = 2
    @JvmField val ENOENT = 2
    @JvmField val EIO = 5
    @JvmField val EBADF = 9
    @JvmField val EINVAL = 22
    @JvmField val ENOSYS = 38
    @JvmField val ENOPROTOOPT = 92
}

class ErrnoException(functionName: String, @JvmField val errno: Int) : Exception("$functionName failed: errno $errno")

class StructStat(@JvmField val st_ino: Long, @JvmField val st_size: Long)

object Os {
    // Linux numbers, as the shared code writes them.
    private const val TCP_KEEPIDLE = 4
    private const val TCP_KEEPINTVL = 5
    private const val TCP_KEEPCNT = 6

    private val sockets = Collections.synchronizedMap(WeakHashMap<FileDescriptor, Socket>())

    internal fun remember(descriptor: FileDescriptor, socket: Socket) {
        sockets[descriptor] = socket
    }

    @JvmStatic
    fun getenv(name: String): String? {
        val size = Kernel32.INSTANCE.GetEnvironmentVariable(name, null, 0)
        if (size == 0) {
            return if (Kernel32.INSTANCE.GetLastError() == WinError.ERROR_ENVVAR_NOT_FOUND) null else ""
        }
        val buffer = CharArray(size)
        val length = Kernel32.INSTANCE.GetEnvironmentVariable(name, buffer, size)
        return String(buffer, 0, length)
    }

    @JvmStatic
    fun setenv(name: String, value: String, overwrite: Boolean) {
        if (name.isEmpty() || '=' in name) throw ErrnoException("setenv", OsConstants.EINVAL)
        if (!overwrite && getenv(name) != null) return
        if (!Kernel32.INSTANCE.SetEnvironmentVariable(name, value)) throw ErrnoException("setenv", OsConstants.EIO)
    }

    @JvmStatic
    fun unsetenv(name: String) {
        if (Kernel32.INSTANCE.SetEnvironmentVariable(name, null)) return
        if (Kernel32.INSTANCE.GetLastError() != WinError.ERROR_ENVVAR_NOT_FOUND) {
            throw ErrnoException("unsetenv", OsConstants.EIO)
        }
    }

    @JvmStatic
    fun setsockoptInt(descriptor: FileDescriptor, level: Int, option: Int, value: Int) {
        val socket = sockets[descriptor] ?: throw ErrnoException("setsockopt", OsConstants.EBADF)
        val known = when (option.takeIf { level == OsConstants.IPPROTO_TCP }) {
            TCP_KEEPIDLE -> ExtendedSocketOptions.TCP_KEEPIDLE
            TCP_KEEPINTVL -> ExtendedSocketOptions.TCP_KEEPINTERVAL
            TCP_KEEPCNT -> ExtendedSocketOptions.TCP_KEEPCOUNT
            else -> null
        }
        if (known == null || known !in socket.supportedOptions()) {
            throw ErrnoException("setsockopt", OsConstants.ENOPROTOOPT)
        }
        socket.setOption(known, value)
    }

    @JvmStatic
    fun stat(path: String): StructStat {
        val file = File(path)
        if (!file.exists()) throw ErrnoException("stat", OsConstants.ENOENT)
        val handle = Kernel32.INSTANCE.CreateFile(
            path, 0,
            WinNT.FILE_SHARE_READ or WinNT.FILE_SHARE_WRITE or WinNT.FILE_SHARE_DELETE,
            null, WinNT.OPEN_EXISTING, WinNT.FILE_FLAG_BACKUP_SEMANTICS, null,
        )
        if (handle == WinBase.INVALID_HANDLE_VALUE) throw ErrnoException("stat", OsConstants.EIO)
        try {
            val info = Memory(24)
            if (!Kernel32.INSTANCE.GetFileInformationByHandleEx(handle, FILE_ID_INFO, info, WinDef_DWORD(24))) {
                throw ErrnoException("stat", OsConstants.EIO)
            }
            return StructStat(info.getLong(8), file.length())
        } finally {
            Kernel32.INSTANCE.CloseHandle(handle)
        }
    }

    @JvmStatic
    fun chmod(path: String, mode: Int): Unit = throw ErrnoException("chmod", OsConstants.ENOSYS)

    @JvmStatic
    fun socketpair(domain: Int, type: Int, protocol: Int, a: FileDescriptor, b: FileDescriptor): Unit =
        throw ErrnoException("socketpair", OsConstants.ENOSYS)

    @JvmStatic
    fun close(descriptor: FileDescriptor): Unit = throw ErrnoException("close", OsConstants.EBADF)

    private const val FILE_ID_INFO = 18
}

private typealias WinDef_DWORD = com.sun.jna.platform.win32.WinDef.DWORD

private fun WinDef_DWORD(value: Int) = com.sun.jna.platform.win32.WinDef.DWORD(value.toLong())
