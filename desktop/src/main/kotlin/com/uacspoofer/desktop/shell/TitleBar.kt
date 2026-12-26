package com.uacspoofer.desktop.shell

import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.platform.win32.WinDef.HWND
import com.sun.jna.ptr.IntByReference
import java.awt.Color
import java.awt.Window

internal object TitleBar {
    private const val CLOAK = 13
    private const val DARK_MODE_BEFORE_2004 = 19
    private const val DARK_MODE = 20
    private const val BORDER_COLOR = 34
    private const val CAPTION_COLOR = 35
    private const val TEXT_COLOR = 36

    fun paint(window: Window, background: Color, text: Color) {
        // Windows 10 has only a light and a dark title bar.
        val dark = if (isDark(background)) 1 else 0
        if (!set(window, DARK_MODE, dark)) set(window, DARK_MODE_BEFORE_2004, dark)
        set(window, CAPTION_COLOR, colorRef(background))
        set(window, BORDER_COLOR, colorRef(background))
        set(window, TEXT_COLOR, colorRef(text))
    }

    fun cloak(window: Window, hidden: Boolean) {
        set(window, CLOAK, if (hidden) 1 else 0)
    }

    fun handle(window: Window) = HWND(Pointer(Native.getWindowID(window)))

    private fun set(window: Window, attribute: Int, value: Int): Boolean = runCatching {
        Win32.dwm.DwmSetWindowAttribute(handle(window), attribute, IntByReference(value), Int.SIZE_BYTES) == 0
    }.getOrDefault(false)

    internal fun isDark(color: Color) = 0.299 * color.red + 0.587 * color.green + 0.114 * color.blue < 128

    internal fun colorRef(color: Color) = color.red or (color.green shl 8) or (color.blue shl 16)
}
