package com.uacspoofer.desktop.shell

import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.Structure
import com.sun.jna.WString
import com.sun.jna.platform.win32.Guid.GUID
import com.sun.jna.platform.win32.WinDef.HICON
import com.sun.jna.platform.win32.WinDef.HMENU
import com.sun.jna.platform.win32.WinDef.HWND
import com.sun.jna.ptr.IntByReference
import com.sun.jna.win32.StdCallLibrary

@Suppress("FunctionName")
internal object Win32 {
    interface User : StdCallLibrary {
        fun AllowSetForegroundWindow(processId: Int): Boolean
        fun MessageBoxW(owner: HWND?, text: WString, title: WString, type: Int): Int
        fun CreatePopupMenu(): HMENU?
        fun AppendMenuW(menu: HMENU, flags: Int, id: Pointer?, text: WString?): Boolean
        fun SetMenuDefaultItem(menu: HMENU, item: Int, byPosition: Int): Boolean
        fun TrackPopupMenuEx(menu: HMENU, flags: Int, x: Int, y: Int, owner: HWND, exclude: Pointer?): Int
        fun DestroyMenu(menu: HMENU): Boolean
        fun CreateIconFromResourceEx(
            bits: ByteArray, size: Int, icon: Boolean, version: Int, width: Int, height: Int, flags: Int,
        ): HICON?
        fun ShowWindowAsync(window: HWND, command: Int): Boolean
        fun SetTimer(window: HWND?, id: Pointer, afterMs: Int, callback: Pointer?): Pointer?
        fun KillTimer(window: HWND, id: Pointer): Boolean

        // Windows 10 1607 and later.
        fun SetThreadDpiAwarenessContext(context: Pointer): Pointer?
        fun GetDpiForWindow(window: HWND?): Int
        fun GetSystemMetricsForDpi(index: Int, dpi: Int): Int
    }

    interface Shell : StdCallLibrary {
        fun Shell_NotifyIconW(message: Int, data: NotifyIconData): Boolean
    }

    interface Dwm : StdCallLibrary {
        fun DwmSetWindowAttribute(window: HWND, attribute: Int, value: IntByReference, size: Int): Int
    }

    @Structure.FieldOrder(
        "cbSize", "hWnd", "uID", "uFlags", "uCallbackMessage", "hIcon", "szTip", "dwState", "dwStateMask",
        "szInfo", "uVersion", "szInfoTitle", "dwInfoFlags", "guidItem", "hBalloonIcon",
    )
    open class NotifyIconData : Structure() {
        @JvmField var cbSize = 0
        @JvmField var hWnd: HWND? = null
        @JvmField var uID = 0
        @JvmField var uFlags = 0
        @JvmField var uCallbackMessage = 0
        @JvmField var hIcon: HICON? = null
        @JvmField var szTip = CharArray(128)
        @JvmField var dwState = 0
        @JvmField var dwStateMask = 0
        @JvmField var szInfo = CharArray(256)
        @JvmField var uVersion = 0
        @JvmField var szInfoTitle = CharArray(64)
        @JvmField var dwInfoFlags = 0
        @JvmField var guidItem = GUID()
        @JvmField var hBalloonIcon: HICON? = null
    }

    const val APP_NAME = "UAC SNI Spoofer"
    const val ASFW_ANY = -1
    private const val MB_ICONERROR = 0x10
    private const val MB_ICONWARNING = 0x30
    private const val MB_SETFOREGROUND = 0x10000

    val user: User = Native.load("user32", User::class.java)
    val shell: Shell by lazy { Native.load("shell32", Shell::class.java) }
    val dwm: Dwm by lazy { Native.load("dwmapi", Dwm::class.java) }

    fun message(text: String, error: Boolean) {
        val flags = MB_SETFOREGROUND or if (error) MB_ICONERROR else MB_ICONWARNING
        user.MessageBoxW(null, WString(text), WString(APP_NAME), flags)
    }
}
