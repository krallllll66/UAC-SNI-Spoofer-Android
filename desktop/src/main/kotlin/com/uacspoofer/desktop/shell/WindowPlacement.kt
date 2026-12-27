package com.uacspoofer.desktop.shell

import android.content.SharedPreferences
import java.awt.Dimension
import java.awt.Frame
import java.awt.GraphicsEnvironment
import java.awt.Insets
import java.awt.Rectangle
import java.awt.Toolkit
import kotlin.math.max
import kotlin.math.min

internal object WindowPlacement {
    val CONTENT = Dimension(400, 820)
    val MINIMUM = Dimension(320, 480)

    private const val GRIP_WIDTH = 80
    private const val GRIP_HEIGHT = 24

    fun place(saved: Rectangle?, screens: List<Rectangle>, frame: Insets): Rectangle {
        val home = saved?.let { screens.firstOrNull { screen -> canBeGrabbed(it, screen) } }
        val free = (home ?: screens.first()).let {
            Rectangle(it.x - frame.left, it.y, it.width + frame.left + frame.right, it.height + frame.bottom)
        }
        val wanted = saved?.size ?: outer(CONTENT, frame)
        val least = outer(MINIMUM, frame)
        val width = min(max(wanted.width, least.width), free.width)
        val height = min(max(wanted.height, least.height), free.height)
        if (saved == null || home == null) {
            return Rectangle(free.x + (free.width - width) / 2, free.y + (free.height - height) / 2, width, height)
        }
        return Rectangle(
            saved.x.coerceIn(free.x, free.x + free.width - width),
            saved.y.coerceIn(free.y, free.y + free.height - height),
            width,
            height,
        )
    }

    fun outer(content: Dimension, frame: Insets) =
        Dimension(content.width + frame.left + frame.right, content.height + frame.top + frame.bottom)

    private fun canBeGrabbed(window: Rectangle, screen: Rectangle): Boolean {
        val seen = Rectangle(window.x, window.y, window.width, GRIP_HEIGHT).intersection(screen)
        return seen.width >= GRIP_WIDTH && seen.height >= GRIP_HEIGHT / 2
    }

    fun bringBack(window: Frame, screens: List<Rectangle> = screens()) {
        // Minimised or maximised, it has no place of its own.
        if (window.extendedState != Frame.NORMAL || screens.any { canBeGrabbed(window.bounds, it) }) return
        window.bounds = place(window.bounds, screens, window.insets)
    }

    fun screens(): List<Rectangle> {
        val environment = GraphicsEnvironment.getLocalGraphicsEnvironment()
        val main = environment.defaultScreenDevice
        return environment.screenDevices.sortedByDescending { it == main }.map { device ->
            val configuration = device.defaultConfiguration
            val taken = Toolkit.getDefaultToolkit().getScreenInsets(configuration)
            configuration.bounds.apply {
                x += taken.left
                y += taken.top
                width -= taken.left + taken.right
                height -= taken.top + taken.bottom
            }
        }
    }
}

internal class ShellSettings(private val preferences: SharedPreferences) {
    var bounds: Rectangle?
        get() {
            val width = preferences.getInt("width", 0)
            val height = preferences.getInt("height", 0)
            if (width <= 0 || height <= 0) return null
            return Rectangle(preferences.getInt("x", 0), preferences.getInt("y", 0), width, height)
        }
        set(value) {
            if (value == null || value == bounds) return
            preferences.edit().putInt("x", value.x).putInt("y", value.y)
                .putInt("width", value.width).putInt("height", value.height).apply()
        }

    fun takeTrayHint(): Boolean {
        if (preferences.getBoolean("tray_hint_shown", false)) return false
        preferences.edit().putBoolean("tray_hint_shown", true).apply()
        return true
    }

    companion object {
        const val FILE = "windows_shell"
    }
}
