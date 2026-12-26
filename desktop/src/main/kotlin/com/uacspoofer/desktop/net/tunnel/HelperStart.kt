package com.uacspoofer.desktop.net.tunnel

import com.sun.jna.Native
import com.sun.jna.platform.win32.Kernel32
import com.sun.jna.platform.win32.Ole32
import com.sun.jna.platform.win32.Shell32
import com.sun.jna.platform.win32.ShellAPI.SHELLEXECUTEINFO
import com.sun.jna.platform.win32.User32
import com.sun.jna.platform.win32.WinNT.HANDLE
import com.sun.jna.ptr.IntByReference
import java.io.File

internal interface HelperProcess : AutoCloseable {
    val pid: Long

    fun exitCode(): Int?
}

internal sealed interface StartOutcome {
    class Started(val process: HelperProcess) : StartOutcome
    class Refused(val problem: TunnelProblem, val code: Int) : StartOutcome
}

internal class ShellStart(private val verb: String = "runas") : (File, String) -> StartOutcome {
    override fun invoke(program: File, arguments: String): StartOutcome {
        val com = Ole32.INSTANCE.CoInitializeEx(null, COINIT_APARTMENTTHREADED or COINIT_DISABLE_OLE1DDE)
        try {
            val info = SHELLEXECUTEINFO().apply {
                cbSize = size()
                fMask = SEE_MASK_NOCLOSEPROCESS or SEE_MASK_NOASYNC or SEE_MASK_FLAG_NO_UI
                lpVerb = verb
                lpFile = program.absolutePath
                lpParameters = arguments
                lpDirectory = program.absoluteFile.parent
                nShow = SW_HIDE
                hwnd = User32.INSTANCE.GetForegroundWindow()?.takeIf { window ->
                    val owner = IntByReference()
                    User32.INSTANCE.GetWindowThreadProcessId(window, owner)
                    owner.value.toLong() == ProcessHandle.current().pid()
                }
            }
            if (!Shell32.INSTANCE.ShellExecuteEx(info)) {
                val code = Native.getLastError()
                return StartOutcome.Refused(problemOf(code), code)
            }
            val handle = info.hProcess ?: return StartOutcome.Refused(TunnelProblem.FAILED, 0)
            return StartOutcome.Started(ShellProcess(handle))
        } finally {
            if (com.toInt() >= 0) Ole32.INSTANCE.CoUninitialize()
        }
    }

    private class ShellProcess(private val handle: HANDLE) : HelperProcess {
        override val pid = Integer.toUnsignedLong(Kernel32.INSTANCE.GetProcessId(handle))
        private var closed = false

        @Synchronized
        override fun exitCode(): Int? {
            if (closed) return -1
            if (Kernel32.INSTANCE.WaitForSingleObject(handle, 0) == WAIT_TIMEOUT) return null
            val code = IntByReference()
            return if (Kernel32.INSTANCE.GetExitCodeProcess(handle, code)) code.value else -1
        }

        @Synchronized
        override fun close() {
            if (closed) return
            closed = true
            Kernel32.INSTANCE.CloseHandle(handle)
        }
    }

    internal companion object {
        fun problemOf(code: Int): TunnelProblem = when (code) {
            1223 -> TunnelProblem.DENIED
            // The file or its folder is not there.
            2, 3 -> TunnelProblem.MISSING
            5, 740 -> TunnelProblem.NO_ADMIN
            225, 226, 1260, 4551, 577 -> TunnelProblem.BLOCKED
            else -> TunnelProblem.FAILED
        }

        private const val SEE_MASK_NOCLOSEPROCESS = 0x40
        private const val SEE_MASK_NOASYNC = 0x100
        private const val SEE_MASK_FLAG_NO_UI = 0x400
        private const val COINIT_APARTMENTTHREADED = 2
        private const val COINIT_DISABLE_OLE1DDE = 4
        private const val SW_HIDE = 0
        private const val WAIT_TIMEOUT = 0x102
    }
}
