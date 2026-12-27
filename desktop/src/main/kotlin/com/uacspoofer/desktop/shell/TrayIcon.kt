package com.uacspoofer.desktop.shell

import android.util.Log
import com.sun.jna.Pointer
import com.sun.jna.WString
import com.sun.jna.platform.win32.Kernel32
import com.sun.jna.platform.win32.User32
import com.sun.jna.platform.win32.WinDef.HICON
import com.sun.jna.platform.win32.WinDef.HWND
import com.sun.jna.platform.win32.WinDef.LPARAM
import com.sun.jna.platform.win32.WinDef.LRESULT
import com.sun.jna.platform.win32.WinDef.WPARAM
import com.sun.jna.platform.win32.WinUser
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

internal enum class TrayCommand { OPEN, CONNECT, DISCONNECT, PAUSE, EXIT }

internal data class TrayView(
    val connected: Boolean,
    val tooltip: String,
    val open: String,
    val toggleText: String,
    val toggle: TrayCommand?,
    val pause: String?,
    val exit: String,
    val rightToLeft: Boolean,
)

internal class TrayIcon(
    first: TrayView,
    private val onCommand: (TrayCommand) -> Unit,
    private val onSessionEnd: () -> Unit,
    private val onFailure: (Throwable) -> Unit,
) {
    @Volatile
    var works = false
        private set

    @Volatile
    private var window: HWND? = null

    private val jobs = ConcurrentLinkedQueue<() -> Unit>()
    private val ready = CountDownLatch(1)

    // The rest belongs to the tray thread.
    private var view = first
    private var icon: HICON? = null
    private var iconKey: Pair<Int, Boolean>? = null
    private var menuOpen = false
    private var attempts = 0
    private var taskbarCreated = 0

    private val procedure = WinUser.WindowProc { window, message, wParam, lParam ->
        try {
            handle(window, message, wParam, lParam)
        } catch (error: Throwable) {
            onFailure(error)
            LRESULT(0)
        }
    }

    init {
        thread(name = "tray", isDaemon = true) {
            try {
                run()
            } catch (error: Throwable) {
                Log.e(TAG, "The tray does not work", error)
            } finally {
                works = false
                ready.countDown()
            }
        }
        ready.await(5, TimeUnit.SECONDS)
    }

    fun update(next: TrayView) = post {
        if (next != view) {
            view = next
            if (works) notify(NIM_MODIFY)
        }
    }

    fun balloon(title: String, text: String) = post {
        if (works) {
            notify(NIM_MODIFY) {
                uFlags = uFlags or NIF_INFO
                put(title, szInfoTitle)
                put(text, szInfo)
                dwInfoFlags = NIIF_USER or NIIF_NOSOUND or NIIF_RESPECT_QUIET_TIME
            }
        }
    }

    fun remove() {
        val done = CountDownLatch(1)
        post {
            if (works) notify(NIM_DELETE)
            works = false
            done.countDown()
        }
        if (window != null) done.await(1, TimeUnit.SECONDS)
    }

    private fun post(job: () -> Unit) {
        jobs += job
        window?.let { user.PostMessage(it, WM_JOB, WPARAM(0), LPARAM(0)) }
    }

    private fun run() {
        runCatching { Win32.user.SetThreadDpiAwarenessContext(Pointer(PER_MONITOR_V2)) }
        val module = Kernel32.INSTANCE.GetModuleHandle(null)
        val type = WinUser.WNDCLASSEX().apply {
            lpfnWndProc = procedure
            hInstance = module
            lpszClassName = "UacSniSpooferTray"
        }
        user.RegisterClassEx(type)
        taskbarCreated = user.RegisterWindowMessage("TaskbarCreated")
        window = user.CreateWindowEx(
            0, type.lpszClassName, Win32.APP_NAME, WinUser.WS_POPUP, 0, 0, 0, 0, null, null, module, null,
        ) ?: error("Windows error ${Kernel32.INSTANCE.GetLastError()}")
        add()
        ready.countDown()
        runJobs()
        val message = WinUser.MSG()
        while (user.GetMessage(message, null, 0, 0) > 0) {
            user.TranslateMessage(message)
            user.DispatchMessage(message)
        }
    }

    private fun runJobs() {
        while (true) (jobs.poll() ?: return)()
    }

    private fun add() {
        works = notify(NIM_ADD) || notify(NIM_MODIFY)
        if (works) {
            notify(NIM_SETVERSION) { uVersion = NOTIFYICON_VERSION_4 }
        } else if (attempts++ < RETRIES) {
            // Right after the login Explorer can be too busy to answer.
            Win32.user.SetTimer(window, Pointer(TIMER_ADD), RETRY_MS, null)
        } else {
            Log.w(TAG, "Windows shows no tray")
        }
    }

    private fun handle(window: HWND, message: Int, wParam: WPARAM, lParam: LPARAM): LRESULT {
        when (message) {
            WM_JOB -> runJobs()
            WM_TRAY -> when (lParam.toInt() and 0xFFFF) {
                NIN_SELECT, NIN_KEYSELECT, NIN_BALLOONUSERCLICK -> onCommand(TrayCommand.OPEN)
                WM_CONTEXTMENU -> menu(window, wParam.toInt().toShort().toInt(), wParam.toInt() shr 16)
            }
            WM_TIMER -> {
                Win32.user.KillTimer(window, Pointer(TIMER_ADD))
                if (!works) add()
            }
            WM_QUERYENDSESSION -> return LRESULT(1)
            WM_ENDSESSION -> if (wParam.toInt() != 0) onSessionEnd()
            WM_CLOSE -> onCommand(TrayCommand.EXIT)
            WM_DPICHANGED, WM_DISPLAYCHANGE -> if (works) notify(NIM_MODIFY)
            taskbarCreated -> {
                attempts = 0
                add()
            }
            else -> return user.DefWindowProc(window, message, wParam, lParam)
        }
        return LRESULT(0)
    }

    private fun menu(window: HWND, x: Int, y: Int) {
        if (menuOpen) return
        val shown = view
        val menu = Win32.user.CreatePopupMenu() ?: return
        menuOpen = true
        try {
            fun add(command: TrayCommand?, text: String) = Win32.user.AppendMenuW(
                menu,
                if (command == null) MF_GRAYED else MF_STRING,
                Pointer((command?.ordinal ?: TrayCommand.entries.size) + 1L),
                WString(text),
            )
            add(TrayCommand.OPEN, shown.open)
            Win32.user.SetMenuDefaultItem(menu, TrayCommand.OPEN.ordinal + 1, 0)
            shown.pause?.let { add(TrayCommand.PAUSE, it) }
            add(shown.toggle, shown.toggleText)
            Win32.user.AppendMenuW(menu, MF_SEPARATOR, null, null)
            add(TrayCommand.EXIT, shown.exit)
            user.SetForegroundWindow(window)
            val direction = if (shown.rightToLeft) TPM_LAYOUTRTL else 0
            val chosen = Win32.user.TrackPopupMenuEx(
                menu, TPM_RETURNCMD or TPM_RIGHTBUTTON or direction, x, y, window, null,
            )
            user.PostMessage(window, WM_NULL, WPARAM(0), LPARAM(0))
            TrayCommand.entries.getOrNull(chosen - 1)?.let(onCommand)
        } finally {
            menuOpen = false
            Win32.user.DestroyMenu(menu)
        }
    }

    private fun notify(message: Int, change: Win32.NotifyIconData.() -> Unit = {}): Boolean {
        val data = Win32.NotifyIconData().apply {
            hWnd = window
            uID = 1
            uFlags = NIF_MESSAGE or NIF_ICON or NIF_TIP or NIF_SHOWTIP
            uCallbackMessage = WM_TRAY
            hIcon = currentIcon()
            put(view.tooltip, szTip)
            change()
            cbSize = size()
        }
        return Win32.shell.Shell_NotifyIconW(message, data)
    }

    private fun currentIcon(): HICON? {
        val size = runCatching {
            Win32.user.GetSystemMetricsForDpi(SM_CXSMICON, Win32.user.GetDpiForWindow(user.FindWindow("Shell_TrayWnd", null)))
        }.getOrDefault(0).takeIf { it > 0 } ?: user.GetSystemMetrics(SM_CXSMICON)
        val key = size to view.connected
        if (key != iconKey) {
            val bits = AppIcon.iconBits(AppIcon.tray(size, view.connected))
            // The tray keeps its own copy of the icon it was given.
            icon?.let(user::DestroyIcon)
            icon = Win32.user.CreateIconFromResourceEx(bits, bits.size, true, ICON_VERSION, size, size, 0)
            iconKey = key
        }
        return icon
    }

    private fun put(text: String, field: CharArray) {
        field.fill('\u0000')
        text.take(field.size - 1).toCharArray().copyInto(field)
    }

    private companion object {
        const val TAG = "Tray"
        val user: User32 = User32.INSTANCE

        const val PER_MONITOR_V2 = -4L
        const val ICON_VERSION = 0x00030000
        const val SM_CXSMICON = 49
        const val TIMER_ADD = 1L
        const val RETRY_MS = 3_000
        const val RETRIES = 10

        const val WM_NULL = 0x0000
        const val WM_CLOSE = 0x0010
        const val WM_QUERYENDSESSION = 0x0011
        const val WM_ENDSESSION = 0x0016
        const val WM_CONTEXTMENU = 0x007B
        const val WM_DISPLAYCHANGE = 0x007E
        const val WM_TIMER = 0x0113
        const val WM_DPICHANGED = 0x02E0
        const val WM_TRAY = 0x8001
        const val WM_JOB = 0x8002
        const val NIN_SELECT = 0x0400
        const val NIN_KEYSELECT = 0x0401
        const val NIN_BALLOONUSERCLICK = 0x0405

        const val NIM_ADD = 0
        const val NIM_MODIFY = 1
        const val NIM_DELETE = 2
        const val NIM_SETVERSION = 4
        const val NOTIFYICON_VERSION_4 = 4
        const val NIF_MESSAGE = 0x01
        const val NIF_ICON = 0x02
        const val NIF_TIP = 0x04
        const val NIF_INFO = 0x10
        const val NIF_SHOWTIP = 0x80
        const val NIIF_USER = 0x04
        const val NIIF_NOSOUND = 0x10
        const val NIIF_RESPECT_QUIET_TIME = 0x80

        const val MF_STRING = 0x0000
        const val MF_GRAYED = 0x0001
        const val MF_SEPARATOR = 0x0800
        const val TPM_RIGHTBUTTON = 0x0002
        const val TPM_RETURNCMD = 0x0100
        const val TPM_LAYOUTRTL = 0x4000
    }
}
